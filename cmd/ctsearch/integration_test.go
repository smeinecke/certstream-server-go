package main

// integration_test.go - ClickHouse-backed handler tests.
//
// These tests are OPT-IN: they need Docker and pull a ~1GB pinned
// ClickHouse image on first run. Enable explicitly:
//
//	CTSEARCH_INTEGRATION=1 go test ./cmd/ctsearch/ -run Integration -v
//
// Default `go test ./...` skips them. When the flag IS set, missing
// docker, pull/startup failure or schema errors FAIL the tests - an
// enabled suite must never silently skip.
//
// The fixture mirrors production exactly where it matters: schema is the
// authoritative SHOW CREATE output of certstream.certs/certs_idx/certs_dom
// (incl. their MVs) and the checked-in schema/dom_stats.sql applied
// verbatim. Rows are inserted ONCE into certs; the MVs fan out to the
// aux tables - the same write path certhoover/certcrawler use in prod.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

const integImage = "clickhouse/clickhouse-server:26.10.5.57"
const integPassword = "integpass"

var (
	integOnce    sync.Once
	integErr     error
	integDocker  string // container name, empty when never started
	integPort    string
	integConn    driver.Conn
	integFixture bool
)

// TestMain removes the ephemeral container at process exit. The suite
// itself is opt-in per test via requireIntegration - nothing here pulls
// or starts docker unless a test asked for it.
func TestMain(m *testing.M) {
	code := m.Run()
	if integDocker != "" {
		exec.Command("docker", "rm", "-f", integDocker).Run()
	}
	os.Exit(code)
}

// startContainer boots the pinned ClickHouse and waits for the native
// protocol to answer. Bounded by an overall 4-minute budget (most of it
// first-pull time).
func startContainer() error {
	if _, err := exec.LookPath("docker"); err != nil {
		return fmt.Errorf("docker not in PATH: %w", err)
	}
	name := fmt.Sprintf("ctsearch-integ-%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
	args := []string{
		"run", "-d", "--rm", "--name", name,
		"--ulimit", "nofile=62144:62144",
		// the image's default user rejects passwordless network auth -
		// the env var makes the entrypoint grant this password instead
		"-e", "CLICKHOUSE_PASSWORD=" + integPassword,
		"-p", "127.0.0.1::9000",
		integImage,
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker run: %v: %s", err, out)
	}
	integDocker = name // registered immediately: cleanup even if setup fails

	po, err := exec.Command("docker", "port", name, "9000/tcp").Output()
	if err != nil {
		return fmt.Errorf("docker port: %v", err)
	}
	// output form: "127.0.0.1:NNNNN"
	integPort = strings.TrimSpace(strings.Split(string(po), "\n")[0])
	integPort = integPort[strings.LastIndex(integPort, ":")+1:]

	// one pool reused across retries - creating one per attempt leaks
	// a background goroutine set per attempt. clickhouse.Open is lazy;
	// the Ping is what dials.
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr:        []string{"127.0.0.1:" + integPort},
		Auth:        clickhouse.Auth{Database: "default", Username: "default", Password: integPassword},
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = conn.Ping(ctx)
		cancel()
		if err == nil {
			integConn = conn
			return nil
		}
		if time.Now().After(deadline) {
			conn.Close()
			logs, _ := exec.Command("docker", "logs", "--tail", "30", name).CombinedOutput()
			return fmt.Errorf("clickhouse not ready in time: %v\nlogs:\n%s", err, logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// schemaStatements mirrors the authoritative production schema (SHOW CREATE
// output, sanitized of codecs/indexes irrelevant at fixture scale only
// where noted). Database name certstream matches production so the
// checked-in dom_stats.sql applies verbatim.
var schemaStatements = []string{
	`CREATE DATABASE IF NOT EXISTS certstream`,
	`CREATE TABLE certstream.certs
	(
		timestamp DateTime DEFAULT now(),
		cert_index UInt64,
		cert_link String,
		domain String,
		hostnames String,
		tld LowCardinality(String),
		root_domain LowCardinality(String),
		fingerprint String,
		not_after UInt64,
		not_before UInt64,
		serial_number String,
		c LowCardinality(String),
		cn String,
		l LowCardinality(String),
		o LowCardinality(String),
		ou LowCardinality(String),
		st LowCardinality(String),
		aggregated String,
		email_address String,
		authority_info_access String,
		authority_key_identifier String,
		basic_constraints LowCardinality(String),
		certificate_policies String,
		ctl_signed_certificate_timestamp String,
		extended_key_usage LowCardinality(String),
		key_usage LowCardinality(String),
		subject_alt_name String,
		subject_key_identifier String,
		signature_algorithm LowCardinality(String),
		domain_rev String MATERIALIZED reverse(domain),
		issuer LowCardinality(String) DEFAULT ''
	)
	ENGINE = MergeTree
	PARTITION BY toYYYYMM(timestamp)
	ORDER BY (domain, not_before, cert_index)`,
	`CREATE TABLE certstream.certs_idx
	(
		cert_index UInt64,
		domain LowCardinality(String),
		timestamp DateTime DEFAULT toDateTime(0)
	)
	ENGINE = MergeTree
	ORDER BY (cert_index, domain)`,
	`CREATE MATERIALIZED VIEW certstream.certs_idx_mv TO certstream.certs_idx
	(cert_index UInt64, domain String, timestamp DateTime)
	AS SELECT cert_index, domain, timestamp FROM certstream.certs`,
	`CREATE TABLE certstream.certs_dom
	(
		domain_rev String,
		domain LowCardinality(String),
		cert_index UInt64,
		timestamp DateTime DEFAULT toDateTime(0)
	)
	ENGINE = MergeTree
	ORDER BY (domain_rev, cert_index)`,
	`CREATE MATERIALIZED VIEW certstream.certs_dom_mv TO certstream.certs_dom
	(domain_rev String, domain String, cert_index UInt64, timestamp DateTime)
	AS SELECT reverse(domain) AS domain_rev, domain, cert_index, timestamp FROM certstream.certs`,
	`CREATE TABLE certstream.issuer_stats
	(
		name String,
		leafs UInt64,
		first_seen DateTime64(3),
		last_seen DateTime64(3),
		to_index UInt64,
		to_ts DateTime64(3)
	)
	ENGINE = MergeTree
	ORDER BY name`,
	`CREATE TABLE certstream.issuers
	(
		aki String,
		url String,
		name String,
		leafs UInt64
	)
	ENGINE = MergeTree
	ORDER BY aki`,
}

// applyDomStatsSQL applies the checked-in schema/dom_stats.sql verbatim:
// comments stripped, split on statement terminators. The file is simple
// DDL - no semicolons inside string literals.
func applyDomStatsSQL(ctx context.Context) error {
	b, err := os.ReadFile("schema/dom_stats.sql")
	if err != nil {
		return fmt.Errorf("read schema/dom_stats.sql: %w", err)
	}
	var cleaned []string
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "--") {
			continue
		}
		cleaned = append(cleaned, ln)
	}
	for _, stmt := range strings.Split(strings.Join(cleaned, "\n"), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if err := integConn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("dom_stats.sql statement failed: %w\n%s", err, stmt)
		}
	}
	return nil
}

// fixtureRow is one certs row. Only the columns the tests exercise are
// set explicitly; the rest stay empty/zero defaults.
type fixtureRow struct {
	Idx       uint64
	Domain    string
	Hostnames []string // rendered into the hostnames json column
	CN        string
	O         string
	Issuer    string
	Serial    string
	FP        string // uppercase colon-hex, the stored form
	AKI       string
	SKI       string
	NotBefore uint64
	NotAfter  uint64
	Timestamp time.Time
	CertLink  string
	TLD       string
	Root      string
}

func insertFixtures(ctx context.Context, rows []fixtureRow) error {
	batch, err := integConn.PrepareBatch(ctx, `INSERT INTO certstream.certs
		(timestamp, cert_index, cert_link, domain, hostnames, tld, root_domain,
		 fingerprint, not_after, not_before, serial_number, c, cn, l, o, ou, st,
		 aggregated, email_address, authority_info_access, authority_key_identifier,
		 basic_constraints, certificate_policies, ctl_signed_certificate_timestamp,
		 extended_key_usage, key_usage, subject_alt_name, subject_key_identifier,
		 signature_algorithm, issuer)`)
	if err != nil {
		return fmt.Errorf("prepare: %w", err)
	}
	for _, r := range rows {
		hn, _ := json.Marshal(r.Hostnames)
		err := batch.Append(
			r.Timestamp, r.Idx, r.CertLink, r.Domain, string(hn), r.TLD, r.Root,
			r.FP, r.NotAfter, r.NotBefore, r.Serial, "US", r.CN, "", r.O, "", "",
			"", "", "", r.AKI, "", "", "", "", "", strings.Join(r.Hostnames, " "), r.SKI,
			"SHA256-RSA", r.Issuer,
		)
		if err != nil {
			return fmt.Errorf("append idx %d: %w", r.Idx, err)
		}
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	return nil
}

func fp20(seed byte) string {
	var b strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "%02X", seed+byte(i))
		if i < 19 {
			b.WriteByte(':')
		}
	}
	return b.String()
}

// buildFixtures is the deterministic corpus every integration test shares.
// Layout:
//   - pivot cert idx 1001: two SAN rows, hostile characters in o/issuer
//   - pagetest.example.com: 16 rows idx 200000+ sharing the pivot issuer
//   - wildcard coverage: only *.wild.example.com exists
//   - collision: idx 4001 twice, different fingerprints
//   - hosts inventory: apex + subs of hosts.example.com
func buildFixtures() []fixtureRow {
	ts := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	nb := uint64(1768000000)
	na := uint64(1898000000) // far future: noexp never hides fixtures
	issuer := `/C=US/O=Let's Encrypt/CN=R11`
	var rows []fixtureRow

	pivotHN := []string{"www.example.com", "example.com"}
	for _, d := range pivotHN {
		rows = append(rows, fixtureRow{
			Idx: 1001, Domain: d, Hostnames: pivotHN,
			CN: "www.example.com", O: "O'Reilly & Sons, Inc.", Issuer: issuer,
			Serial: "03:AB:CD:EF", FP: fp20(0x10), AKI: "keyid:aa:bb:cc:dd", SKI: "keyid:01:02:03:04",
			NotBefore: nb, NotAfter: na, Timestamp: ts,
			TLD: "com", Root: "example.com",
		})
	}
	for i := 0; i < 16; i++ {
		rows = append(rows, fixtureRow{
			Idx: 200000 + uint64(i), Domain: "pagetest.example.com",
			Hostnames: []string{"pagetest.example.com"},
			CN:        "pagetest.example.com", O: "O'Reilly & Sons, Inc.", Issuer: issuer,
			Serial: fmt.Sprintf("10:%02X", i), FP: fp20(byte(0x40 + i)),
			AKI: "keyid:aa:bb:cc:dd", SKI: fmt.Sprintf("keyid:ee:%02x", i),
			NotBefore: nb, NotAfter: na, Timestamp: ts.Add(time.Duration(i) * time.Hour),
			TLD: "com", Root: "example.com",
		})
	}
	rows = append(rows, fixtureRow{
		Idx: 3001, Domain: "*.wild.example.com", Hostnames: []string{"*.wild.example.com"},
		CN: "*.wild.example.com", O: "Wildcard Org", Issuer: issuer,
		Serial: "20:01", FP: fp20(0x80), AKI: "keyid:aa:bb:cc:dd", SKI: "keyid:05:05",
		NotBefore: nb, NotAfter: na, Timestamp: ts, TLD: "com", Root: "example.com",
	})
	for i, fp := range []byte{0x90, 0xA0} {
		rows = append(rows, fixtureRow{
			Idx: 4001, Domain: "collide.example.com", Hostnames: []string{"collide.example.com"},
			CN: fmt.Sprintf("collide-%c.example.com", 'a'+i), O: "Collision Org", Issuer: issuer,
			Serial: fmt.Sprintf("30:0%d", i), FP: fp20(fp),
			AKI: "keyid:aa:bb:cc:dd", SKI: fmt.Sprintf("keyid:c%d", i),
			NotBefore: nb, NotAfter: na, Timestamp: ts, TLD: "com", Root: "example.com",
		})
	}
	for i, d := range []string{"hosts.example.com", "a.hosts.example.com", "b.hosts.example.com", "x.y.hosts.example.com"} {
		rows = append(rows, fixtureRow{
			Idx: uint64(5001 + i), Domain: d, Hostnames: []string{d},
			CN: d, O: "Hosts Org", Issuer: issuer,
			Serial: fmt.Sprintf("40:0%d", i), FP: fp20(byte(0xB0 + i)),
			AKI: "keyid:aa:bb:cc:dd", SKI: fmt.Sprintf("keyid:h%d", i),
			NotBefore: nb, NotAfter: na, Timestamp: ts.Add(time.Duration(i) * 24 * time.Hour),
			TLD: "com", Root: "example.com",
		})
	}
	return rows
}

func integSetup() error {
	if err := startContainer(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, stmt := range schemaStatements {
		if err := integConn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("schema: %w\n%s", err, stmt)
		}
	}
	if err := applyDomStatsSQL(ctx); err != nil {
		return err
	}
	if err := insertFixtures(ctx, buildFixtures()); err != nil {
		return err
	}
	integFixture = true
	return nil
}

// requireIntegration gates a test on the opt-in flag and the shared
// harness, then prepares the process globals handlers depend on.
// Enabled-but-broken must fail, never silently pass.
func requireIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("CTSEARCH_INTEGRATION") != "1" && os.Getenv("CTSEARCH_E2E") != "1" {
		t.Skip("integration tests disabled - set CTSEARCH_INTEGRATION=1 (needs docker)")
	}
	integOnce.Do(func() { integErr = integSetup() })
	if integErr != nil {
		t.Fatalf("integration setup failed: %v", integErr)
	}
	chConn = integConn
	base = "/"
	// the readiness cache is process-global - scenarios mutate it
	resetAggReadyCache()
	t.Cleanup(resetAggReadyCache)
}

func resetAggReadyCache() {
	aggReadyCache.Lock()
	aggReadyCache.at = time.Time{}
	aggReadyCache.ok = false
	aggReadyCache.Unlock()
}

// serveMux spins the real routing table behind httptest and wires cleanup.
func serveMux(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(newMux())
	t.Cleanup(srv.Close)
	return srv
}

// getHTML fetches a page through the inline (non-browser) HTML path and
// fails the test on non-200.
func getHTML(t *testing.T, srv *httptest.Server, path string) string {
	t.Helper()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: status %d: %.300s", path, resp.StatusCode, b)
	}
	return string(b)
}

// searchHref builds a /search URL from raw param values, encoding exactly
// once - the same encoding a browser performs.
func searchHref(vals url.Values) string {
	return "/search?" + vals.Encode()
}

// --- test bodies ------------------------------------------------------------

// certLinks extracts the cert_index values linked from a result page.
func certLinks(t *testing.T, htmlStr string) []uint64 {
	t.Helper()
	var out []uint64
	for _, a := range extractAnchors(t, htmlStr) {
		if strings.HasPrefix(a.href, "cert/") {
			var idx uint64
			if n, err := fmt.Sscanf(strings.SplitN(a.href[5:], "/", 2)[0], "%d", &idx); n == 1 && err == nil {
				out = append(out, idx)
			}
		}
	}
	return out
}

// nextPageHref finds the rendered "next page" footer link, "" if absent.
func nextPageHref(t *testing.T, htmlStr string) string {
	t.Helper()
	for _, a := range extractAnchors(t, htmlStr) {
		if strings.Contains(a.text, "next") && strings.Contains(a.href, "search") {
			return a.href
		}
	}
	return ""
}

func TestIntegrationPivotFollowThrough(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)

	page := getHTML(t, srv, "/cert/1001")
	if strings.Contains(page, "ambiguous cert_index") {
		t.Fatal("pivot cert idx 1001 must be unambiguous (same fp on both SAN rows)")
	}

	// every pivot link on the page, keyed by its decoded q prefix
	type pivot struct {
		q    string
		href string
	}
	var pivots []pivot
	for _, a := range extractAnchors(t, page) {
		q, _, ok := searchLinkQuery(t, a.href)
		if ok {
			pivots = append(pivots, pivot{q, a.href})
		}
	}
	if len(pivots) < 6 {
		t.Fatalf("expected at least 6 pivot links on cert page, got %d", len(pivots))
	}

	mustContain := map[string]bool{
		"cn:": false, "o:": false, "serial:": false,
		"aki:": false, "ski:": false, "issuer:": false,
	}
	for _, p := range pivots {
		for prefix := range mustContain {
			if strings.HasPrefix(p.q, prefix) {
				mustContain[prefix] = true
			}
		}
		// follow the link exactly as rendered - this is the round trip
		// that was broken: the query must parse and return rows
		u, err := url.Parse(strings.ReplaceAll(p.href, "&amp;", "&"))
		if err != nil {
			t.Fatalf("pivot href %q unparsable: %v", p.href, err)
		}
		res := getHTML(t, srv, u.String())
		if strings.Contains(res, `class="err"`) || strings.Contains(res, `class="err `) {
			t.Errorf("pivot %q result page shows error", p.q)
		}
		if len(certLinks(t, res)) == 0 {
			t.Errorf("pivot %q followed to zero result rows", p.q)
		}
	}
	for prefix, found := range mustContain {
		if !found {
			t.Errorf("no %s pivot on cert page", prefix)
		}
	}

	// the exact-count invariants: the o: pivot covers pivot+pagination rows
	for _, p := range pivots {
		if strings.HasPrefix(p.q, "o:") {
			u, _ := url.Parse(strings.ReplaceAll(p.href, "&amp;", "&"))
			res := getHTML(t, srv, u.String())
			// idx 1001 and the pagination rows share O'Reilly & Sons, Inc.
			if got := len(certLinks(t, res)); got != 18 {
				t.Errorf("o: pivot yields %d rows, want 18 (16 pagination + 2 pivot SAN rows)", got)
			}
		}
		if strings.HasPrefix(p.q, "issuer:") {
			u, _ := url.Parse(strings.ReplaceAll(p.href, "&amp;", "&"))
			res := getHTML(t, srv, u.String())
			if got := len(certLinks(t, res)); got != 25 {
				t.Errorf("issuer: pivot yields %d rows, want 25 (entire fixture corpus)", got)
			}
		}
	}
}

func TestIntegrationPagination(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)

	// small explicit page limit: 16 rows -> 4 pages of 5,5,5,1
	old := *flagLimit
	*flagLimit = 5
	t.Cleanup(func() { *flagLimit = old })

	collect := func(t *testing.T, startHref string) (pages int, idxs map[uint64]int) {
		t.Helper()
		idxs = map[uint64]int{}
		href := startHref
		for pages = 1; pages <= 10; pages++ {
			htmlStr := getHTML(t, srv, href)
			for _, ci := range certLinks(t, htmlStr) {
				idxs[ci]++
			}
			next := nextPageHref(t, htmlStr)
			if next == "" {
				return pages, idxs
			}
			u, err := url.Parse(strings.ReplaceAll(next, "&amp;", "&"))
			if err != nil {
				t.Fatalf("next href unparsable: %v", err)
			}
			href = u.String()
		}
		t.Fatal("pagination did not terminate within 10 pages - cursor loop?")
		return 0, nil
	}

	// plain domain: 16 rows in pagetest.example.com
	pages, idxs := collect(t, searchHref(url.Values{"q": {"pagetest.example.com"}}))
	if pages != 4 {
		t.Errorf("plain domain: %d pages, want 4", pages)
	}
	if len(idxs) != 16 {
		t.Errorf("plain domain: %d distinct rows, want 16", len(idxs))
	}
	for ci, n := range idxs {
		if n != 1 {
			t.Errorf("cert_index %d appears on %d pages - cursor overlap", ci, n)
		}
		if ci < 200000 || ci > 200015 {
			t.Errorf("unexpected cert_index %d in pagetest results", ci)
		}
	}

	// quoted operator query: o:"O'Reilly & Sons, Inc." - the regression
	// case. 18 rows (16 pagination + 2 pivot SAN rows).
	pages, idxs = collect(t, searchHref(url.Values{"q": {`o:"O'Reilly & Sons, Inc."`}}))
	if pages != 4 {
		t.Errorf("operator query: %d pages, want 4", pages)
	}
	// rows are per (cert_index, domain): the pivot cert idx 1001 legitimately
	// appears twice (two SAN rows of the same cert), everything else once.
	// 17 distinct indexes, 18 total appearances.
	if len(idxs) != 17 {
		t.Errorf("operator query: %d distinct indexes, want 17", len(idxs))
	}
	total := 0
	for ci, n := range idxs {
		total += n
		want := 1
		if ci == 1001 {
			want = 2
		}
		if n != want {
			t.Errorf("cert_index %d appears %d times, want %d - cursor overlap", ci, n, want)
		}
	}
	if total != 18 {
		t.Errorf("operator query: %d total row appearances, want 18", total)
	}
}

func TestIntegrationHosts(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)
	ctx := context.Background()

	// both paths must produce the same inventory: 4 names, 1 cert each
	assertInventory := func(t *testing.T, phase string) {
		t.Helper()
		htmlStr := getHTML(t, srv, searchHref(url.Values{"q": {"hosts:hosts.example.com"}}))
		if strings.Contains(htmlStr, `class="err"`) || strings.Contains(htmlStr, `class="err `) {
			t.Fatalf("%s: hosts query errored", phase)
		}
		for _, want := range []string{"hosts.example.com", "a.hosts.example.com", "b.hosts.example.com", "x.y.hosts.example.com"} {
			if !strings.Contains(htmlStr, want) {
				t.Errorf("%s: inventory misses %s", phase, want)
			}
		}
		// inventory rows are anchors back into plain-domain searches
		rowLinks := 0
		for _, a := range extractAnchors(t, htmlStr) {
			if q, _, ok := searchLinkQuery(t, a.href); ok && q == a.text && strings.HasSuffix(q, "hosts.example.com") {
				rowLinks++
			}
		}
		if rowLinks != 4 {
			t.Errorf("%s: %d inventory rows, want 4", phase, rowLinks)
		}
		// cert links must be well-formed (the nameRow fingerprint regression:
		// rows truncated mid-tag when .Fingerprint errored the template)
		for _, ci := range certLinks(t, htmlStr) {
			if ci < 5001 || ci > 5004 {
				t.Errorf("%s: unexpected cert link %d in inventory", phase, ci)
			}
		}
	}

	// scenario 1: no readiness marker - live GROUP BY fallback path
	integConn.Exec(ctx, "TRUNCATE TABLE certstream.dom_stats_meta")
	resetAggReadyCache()
	assertInventory(t, "live-fallback")

	// scenario 2: marker present - dom_stats aggregate path
	if err := integConn.Exec(ctx, "INSERT INTO certstream.dom_stats_meta (k, v) VALUES ('backfill_complete', '1')"); err != nil {
		t.Fatalf("insert readiness marker: %v", err)
	}
	resetAggReadyCache()
	assertInventory(t, "aggregate")

	// rejections
	for _, q := range []string{"hosts:", "hosts:x*.com", "hosts:exa mple.com"} {
		htmlStr := getHTML(t, srv, searchHref(url.Values{"q": {q}}))
		if !strings.Contains(htmlStr, "hosts:") {
			t.Errorf("query %q: expected hosts error text in page", q)
		}
	}
	dedupHTML := getHTML(t, srv, searchHref(url.Values{"q": {"hosts:hosts.example.com"}, "dedup": {"1"}}))
	if !strings.Contains(dedupHTML, "does not support") {
		t.Error("hosts: with dedup must be rejected explicitly")
	}

	// host cursors: limit 2 -> two pages, disjoint coverage of all 4 names
	old := *flagLimit
	*flagLimit = 2
	defer func() { *flagLimit = old }()
	seen := map[string]int{}
	href := searchHref(url.Values{"q": {"hosts:hosts.example.com"}})
	for page := 1; page <= 6; page++ {
		htmlStr := getHTML(t, srv, href)
		for _, a := range extractAnchors(t, htmlStr) {
			if q, _, ok := searchLinkQuery(t, a.href); ok && strings.HasSuffix(q, "hosts.example.com") && !strings.HasPrefix(q, "hosts:") {
				seen[q]++
			}
		}
		next := nextPageHref(t, htmlStr)
		if next == "" {
			break
		}
		u, _ := url.Parse(strings.ReplaceAll(next, "&amp;", "&"))
		// the cursor param must be present and decode to a plain domain
		if u.Query().Get("afterd") == "" {
			t.Fatalf("page %d: hosts next link lacks afterd cursor", page)
		}
		href = u.String()
	}
	if len(seen) != 4 {
		t.Errorf("hosts paging covered %d distinct names, want 4", len(seen))
	}
	for d, n := range seen {
		if n != 1 {
			t.Errorf("host %s seen on %d pages - cursor overlap", d, n)
		}
	}
}

func TestIntegrationWildcardFallback(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)

	htmlStr := getHTML(t, srv, searchHref(url.Values{"q": {"app.wild.example.com"}}))
	// exact-miss on app.wild.example.com; coverage comes via *.wild.example.com
	if !strings.Contains(htmlStr, "wildcard fallback") {
		t.Error("fallback note missing on exact-miss bare-hostname query")
	}
	if !strings.Contains(htmlStr, "*.wild.example.com") {
		t.Error("page does not name the covering wildcard parent")
	}
	found := false
	for _, ci := range certLinks(t, htmlStr) {
		if ci == 3001 {
			found = true
		}
	}
	if !found {
		t.Error("wildcard parent cert (idx 3001) missing from fallback rows")
	}

	// wc propagation into pagination is covered structurally by
	// TestFootTplNextLinkRoundTrip - the single fallback row here does
	// not paginate.

	// a non-empty exact match must NOT trigger the fallback note
	htmlStr = getHTML(t, srv, searchHref(url.Values{"q": {"pagetest.example.com"}}))
	if strings.Contains(htmlStr, "wildcard fallback") {
		t.Error("fallback note rendered on a query with exact matches")
	}
}

func TestIntegrationCollisionDisambiguation(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)

	page := getHTML(t, srv, "/cert/4001")
	if !strings.Contains(page, "ambiguous cert_index") {
		t.Fatal("idx 4001 carries two certificates - candidates page expected")
	}
	var fpLinks []string
	for _, a := range extractAnchors(t, page) {
		if strings.HasPrefix(a.href, "cert/4001/") {
			fpLinks = append(fpLinks, a.href)
		}
	}
	if len(fpLinks) != 2 {
		t.Fatalf("candidates page offers %d fingerprint links, want 2", len(fpLinks))
	}
	for _, href := range fpLinks {
		fp := strings.TrimPrefix(href, "cert/4001/")
		if len(fp) != 40 || strings.Contains(fp, ":") {
			t.Errorf("REST fingerprint %q is not colonless 40-hex", fp)
		}
		sub := getHTML(t, srv, "/"+href)
		if strings.Contains(sub, "ambiguous") {
			t.Errorf("fingerprinted link %s still ambiguous", href)
		}
		if !strings.Contains(sub, "collide-") {
			t.Errorf("fingerprinted link %s yields no cert detail", href)
		}
	}
	// the two candidates must differ
	if fpLinks[0] == fpLinks[1] {
		t.Error("both candidate links identical - disambiguation impossible")
	}
}

func TestIntegrationJSONConsistency(t *testing.T) {
	requireIntegration(t)
	srv := serveMux(t)

	old := *flagLimit
	*flagLimit = 5
	t.Cleanup(func() { *flagLimit = old })

	// HTML footer cursor
	htmlStr := getHTML(t, srv, searchHref(url.Values{"q": {"pagetest.example.com"}}))
	next := nextPageHref(t, htmlStr)
	if next == "" {
		t.Fatal("no next link on page 1 of 16-row fixture with limit 5")
	}
	u, _ := url.Parse(strings.ReplaceAll(next, "&amp;", "&"))
	htmlAfter := u.Query().Get("after")
	if htmlAfter == "" {
		t.Fatal("HTML footer lacks after cursor")
	}

	// NDJSON terminator cursor for the same query
	req, _ := http.NewRequest("GET", srv.URL+searchHref(url.Values{"q": {"pagetest.example.com"}, "output": {"json"}}), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("ndjson GET: %v", err)
	}
	defer resp.Body.Close()
	var end map[string]any
	rowCount := 0
	dec := json.NewDecoder(resp.Body)
	for dec.More() {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			break
		}
		switch obj["type"] {
		case "row":
			rowCount++
		case "end":
			end = obj
		}
	}
	if end == nil {
		t.Fatal("NDJSON stream lacks end terminator")
	}
	if rowCount != 5 {
		t.Errorf("NDJSON page 1 rows = %d, want 5", rowCount)
	}
	na, _ := end["next_after"].(float64)
	if fmt.Sprint(uint64(na)) != htmlAfter {
		t.Errorf("cursor mismatch: HTML after=%s NDJSON next_after=%v", htmlAfter, end["next_after"])
	}
}

func TestIntegrationStatsContract(t *testing.T) {
	requireIntegration(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := integConn.Exec(ctx, `INSERT INTO certstream.issuer_stats
		(name, leafs, first_seen, last_seen, to_index, to_ts) VALUES
		('/C=US/O=Lets Encrypt/CN=R11', 3, now64(3), now64(3), 0, now64(3)),
		('/CN=Other Test CA', 1, now64(3), now64(3), 0, now64(3))`); err != nil {
		t.Fatalf("insert issuer stats: %v", err)
	}

	dir := t.TempDir()
	idxPath := dir + "/ct_index.json"
	if err := os.WriteFile(idxPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	oldIdx := *flagCTIndex
	*flagCTIndex = idxPath
	t.Cleanup(func() { *flagCTIndex = oldIdx })

	srv := serveMux(t)
	resp, err := http.Get(srv.URL + "/stats?output=json")
	if err != nil {
		t.Fatalf("stats get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("stats status %d: %.300s", resp.StatusCode, body)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("stats json: %v\n%s", err, body)
	}
	for _, key := range []string{"ingest_rows_per_min_15m", "ingest_rows_per_min_1h", "ingest_rows_per_min_24h", "table_storage", "total_storage_bytes", "monitored_log_count", "recovery_file_age_seconds"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("stats json lacks %s: %s", key, body)
		}
	}
	var st statsResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if st.TotalCerts == 0 || st.StorageBytes == 0 || st.ActiveParts == 0 {
		t.Errorf("legacy stats empty: %+v", st)
	}
	if st.IngestPerMin <= 0 || st.Ingest15m == nil || *st.Ingest15m != st.IngestPerMin {
		t.Errorf("ingest alias/windows inconsistent: legacy=%v 15m=%v", st.IngestPerMin, st.Ingest15m)
	}
	if st.TotalStorageBytes == nil || *st.TotalStorageBytes < st.StorageBytes {
		t.Errorf("total storage %v does not cover main-table storage %d", st.TotalStorageBytes, st.StorageBytes)
	}
	found := map[string]bool{}
	for _, ts := range st.TableStorage {
		found[ts.Name] = true
		if ts.Name == "certs" && (ts.BytesOnDisk != st.StorageBytes || ts.ActiveParts != st.ActiveParts) {
			t.Errorf("main table group mismatch: %+v vs %d/%d", ts, st.StorageBytes, st.ActiveParts)
		}
	}
	for _, name := range []string{"certs", "certs_idx", "certs_dom", "issuer_stats", "dom_stats"} {
		if !found[name] {
			t.Errorf("table_storage lacks %s: %+v", name, st.TableStorage)
		}
	}
	if st.MonitoredLogCount == nil || *st.MonitoredLogCount != 0 {
		t.Errorf("valid empty recovery map count %v, want present zero", st.MonitoredLogCount)
	}
	if st.RecoveryFileAgeSeconds == nil {
		t.Error("recovery age missing for existing file")
	}
	if len(st.TopIssuers) == 0 {
		t.Fatal("top issuers empty")
	}
	if st.TopIssuers[0].Leafs != 3 || st.TopIssuers[0].SharePct != 75 {
		t.Errorf("top issuer leaf/share = %d/%.3f, want 3/75", st.TopIssuers[0].Leafs, st.TopIssuers[0].SharePct)
	}
}
