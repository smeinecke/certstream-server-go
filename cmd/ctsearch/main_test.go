package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func TestDomScope(t *testing.T) {
	w, args := domScope("github.com")
	if w != `domain_rev = ? OR startsWith(domain_rev, ?)` {
		t.Fatalf("unexpected predicate: %s", w)
	}
	if args[0] != "moc.buhtig" || args[1] != "moc.buhtig." {
		t.Fatalf("unexpected args: %v", args)
	}
}

func TestParseQueryDomScope(t *testing.T) {
	cases := []struct {
		q          string
		wantDom    bool   // domwhere must be set
		wantPrefix string // expected prefix arg for startsWith
	}{
		{"github.com", true, "moc.buhtig."},         // plain domain: apex + subdomains
		{"%.github.com", true, "moc.buhtig."},       // suffix: same coverage
		{"*.co.uk", true, "ku.oc."},                 // deeper suffix
		{"%.de", true, "ed."},                       // bare TLD
		{"%foo.github.com", true, "moc.buhtig.oof"}, // leading-wildcard suffix
		{"%foo%bar", false, ""},                     // substring: stays on certs_idx
		{"git%.com", false, ""},                     // literal prefix: PK range on certs
		{"12345", false, ""},                        // cert index
		{"cn:test", false, ""},                      // cn lookup
		{"names:github.com", false, ""},             // names aggregation on certs
	}
	for _, c := range cases {
		p := parseQuery(c.q)
		if c.wantDom {
			if p.domwhere == "" {
				t.Fatalf("%q: domwhere empty, want set", c.q)
			}
			found := false
			for _, a := range p.domargs {
				if s, ok := a.(string); ok && s == c.wantPrefix {
					found = true
				}
			}
			if !found {
				t.Fatalf("%q: domargs %v lacks prefix %q", c.q, p.domargs, c.wantPrefix)
			}
		} else if p.domwhere != "" {
			t.Fatalf("%q: domwhere %q set unexpectedly", c.q, p.domwhere)
		}
	}
}

func TestParseQuerySubdomainPhase2(t *testing.T) {
	// A bare subdomain like www.google.com has no root_domain value of
	// its own - phase 2 must filter by the SAN-exact predicate instead
	// or every result row is filtered out.
	p := parseQuery("www.google.com")
	if p.p2where != `domain = ? OR endsWith(domain, ?)` {
		t.Fatalf("p2where = %q, want SAN-exact predicate", p.p2where)
	}
	if p.p2args[0] != "www.google.com" || p.p2args[1] != ".www.google.com" {
		t.Fatalf("p2args = %v", p.p2args)
	}
	if p.domwhere == "" {
		t.Fatal("domwhere empty - phase 1 must range-seek certs_dom")
	}
}

func TestParseQueryDomainKeyword(t *testing.T) {
	// domain: searches the root_domain field literally. For a valid
	// eTLD+1 input, phase 1 can still seek certs_dom (scope is exactly
	// equivalent) while phase 2 re-applies root_domain = ? verbatim.
	p := parseQuery("domain:github.com")
	if p.where != `root_domain = ?` || p.args[0] != "github.com" {
		t.Fatalf("where/args = %q %v", p.where, p.args)
	}
	if p.p2where != `root_domain = ?` || p.p2args[0] != "github.com" {
		t.Fatalf("p2 = %q %v - root_domain must be re-applied", p.p2where, p.p2args)
	}
	if p.domwhere == "" {
		t.Fatal("eTLD+1 input should still phase-1 through certs_dom")
	}

	// A public suffix is not a valid eTLD+1 - no certs_dom shortcut or
	// co.uk would wrongly cover every domain under the suffix.
	p = parseQuery("domain:co.uk")
	if p.where != `root_domain = ?` || p.args[0] != "co.uk" {
		t.Fatalf("where/args = %q %v", p.where, p.args)
	}
	if p.domwhere != "" {
		t.Fatalf("domwhere %q set for public-suffix input", p.domwhere)
	}

	// A deeper name is not eTLD+1 either - stays literal.
	p = parseQuery("domain:www.github.com")
	if p.domwhere != "" {
		t.Fatalf("domwhere set for non-eTLD+1 input: %q", p.domwhere)
	}
	if p.args[0] != "www.github.com" {
		t.Fatalf("args = %v", p.args)
	}
}

func TestNamesQueryPublicSuffixPrefilter(t *testing.T) {
	// names:%.x.github.io - github.io is a public suffix, so the
	// root_domain prefilter must be the eTLD+1 (x.github.io), not the
	// last two labels (github.io can never be a root_domain).
	p := parseQuery("names:%.x.github.io")
	want := `root_domain = ? AND (domain = ? OR endsWith(domain, ?))`
	if p.where != want {
		t.Fatalf("where = %q", p.where)
	}
	if p.args[0] != "x.github.io" || p.args[1] != "x.github.io" || p.args[2] != ".x.github.io" {
		t.Fatalf("args = %v", p.args)
	}

	// names:%.github.io - the suffix IS a public suffix: no eTLD+1
	// exists, so no root_domain prefilter is possible (scan instead of
	// the wrong empty result lastTwoLabels produced before).
	p = parseQuery("names:%.github.io")
	if want := `domain = ? OR endsWith(domain, ?)`; p.where != want {
		t.Fatalf("where = %q, want %q", p.where, want)
	}
}

func TestParseQueryIssuer(t *testing.T) {
	p := parseQuery("issuer:Let's Encrypt")
	if p.kind != "issuer" || len(p.args) != 1 || p.args[0] != "Let's Encrypt" {
		t.Fatalf("issuer parse = %+v", p)
	}
	if !strings.Contains(p.where, "issuer") {
		t.Fatalf("where = %q", p.where)
	}
}

func TestNormKeyIDAndParse(t *testing.T) {
	cases := map[string]string{
		"90:77:92:35":       "keyid:90:77:92:35",
		"keyid:90:77:92:35": "keyid:90:77:92:35",
		"90779235":          "keyid:90:77:92:35",
		"KEYID:90:77:92:35": "keyid:90:77:92:35",
		"90-77-92-35":       "keyid:90:77:92:35",
		"90 77 92 35":       "keyid:90:77:92:35",
		"":                  "",
		"zz":                "",
		"907":               "", // odd hex count
	}
	for in, want := range cases {
		if got := normKeyID(in); got != want {
			t.Fatalf("normKeyID(%q) = %q, want %q", in, got, want)
		}
	}
	p := parseQuery("aki:90779235")
	if p.kind != "authority key id" || p.args[0] != "keyid:90:77:92:35" {
		t.Fatalf("aki parse = %+v", p)
	}
	p = parseQuery("ski:keyid:90779235")
	if p.kind != "subject key id" || p.args[0] != "keyid:90:77:92:35" {
		t.Fatalf("ski parse = %+v", p)
	}
	if p := parseQuery("aki:not-hex-ok"); p.where != `1 = 0` {
		t.Fatalf("invalid aki should match nothing, got %q", p.where)
	}
}

func TestIssuerCN(t *testing.T) {
	if got := issuerCN("/C=US/O=Let's Encrypt/CN=R11"); got != "R11" {
		t.Fatalf("got %q", got)
	}
	if got := issuerCN("/C=US/OU=ca.example"); got != "OU=ca.example" {
		t.Fatalf("no-CN fallback got %q", got)
	}
	if got := issuerCN(""); got != "" {
		t.Fatalf("empty got %q", got)
	}
}

func TestHlTermsAndText(t *testing.T) {
	// wildcard fragments become highlight terms
	p := parseQuery("*foo*bar*")
	if terms := hlTerms(p); len(terms) != 2 || terms[0] != "foo" || terms[1] != "bar" {
		t.Fatalf("terms = %v", terms)
	}
	// plain domain highlights itself
	p = parseQuery("github.com")
	if terms := hlTerms(p); len(terms) == 0 || terms[0] != "github.com" {
		t.Fatalf("terms = %v", terms)
	}
	// fingerprint queries produce no name highlights
	p = parseQuery("fp:abc")
	if terms := hlTerms(p); len(terms) != 0 {
		t.Fatalf("terms = %v", terms)
	}
	// escaping is kept, matches are case-insensitive and marked
	out := string(hlText("x<FOO.bar", []string{"foo."}))
	if !strings.Contains(out, "x&lt;<mark class=") || !strings.Contains(out, ">FOO.</mark>bar") {
		t.Fatalf("out = %q", out)
	}
}

func TestParseQueryNewFilters(t *testing.T) {
	cases := []struct {
		q, kind, wantWhere string
	}{
		{"c:tw", "subject C", `upper(c) = ?`},
		{"o:google", "subject O", `positionCaseInsensitive(o, ?) > 0`},
		{"ou:pki", "subject OU", `positionCaseInsensitive(ou, ?) > 0`},
		{"ca:", "CA certs", `basic_constraints = 'CA:TRUE'`},
		{"ca:0", "not CA", `basic_constraints != 'CA:TRUE'`},
		{"selfsigned:", "self-signed", `issuer != '' AND issuer = aggregated`},
		{"wildcard:", "wildcard names", `domain LIKE '*%'`},
		{"valid:", "currently valid", `not_before <= ? AND not_after >= ?`},
	}
	for _, c := range cases {
		p := parseQuery(c.q)
		if p.kind != c.kind || p.where != c.wantWhere {
			t.Fatalf("%q: kind=%q where=%q", c.q, p.kind, p.where)
		}
	}

	// valueless operators must reject trailing values rather than silently
	// dropping them and running unscoped (corpus-wide) - before the fix
	// wildcard:example.com parsed exactly like bare wildcard:
	for _, q := range []string{"wildcard:example.com", "selfsigned:x", "valid:7d"} {
		p := parseQuery(q)
		if p.where != `1 = 0` {
			t.Fatalf("%q: expected rejection no-op, got where=%q kind=%q", q, p.where, p.kind)
		}
	}
}

func TestParseQueryTimeSpec(t *testing.T) {
	p := parseQuery("exp<30d")
	if !strings.Contains(p.where, "not_after < ?") {
		t.Fatalf("exp<30d where = %q", p.where)
	}
	p = parseQuery("nb>7d")
	if !strings.Contains(p.where, "not_before > ?") {
		t.Fatalf("nb>7d where = %q", p.where)
	}
	if op, ts, ok := timeSpec("<1735689600"); !ok || op != "<" || ts != 1735689600 {
		t.Fatalf("epoch timespec = %q %d %v", op, ts, ok)
	}
	if _, _, ok := timeSpec("x30d"); ok {
		t.Fatal("invalid timespec should fail")
	}
}

func TestSplitTermsCompound(t *testing.T) {
	cases := map[string][]string{
		"a.com b.com":                  {"a.com", "b.com"},
		`issuer:"Let's Encrypt" a.com`: {"issuer:Let's Encrypt", "a.com"},
		"issuer:Let's Encrypt":         {"issuer:Let's Encrypt"},
		"issuer:R11 github.com":        {"issuer:R11", "github.com"},
		"o:Go Daddy a.com":             {"o:Go Daddy", "a.com"},
	}
	for in, want := range cases {
		got := splitTerms(in)
		if len(got) != len(want) {
			t.Fatalf("%q -> %v, want %v", in, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%q -> %v, want %v", in, got, want)
			}
		}
	}
}

func TestParseQueryCompound(t *testing.T) {
	// domain + non-domain: dom index path survives, phase-2 is OR-domain AND-other
	p := parseQuery("github.com issuer:encrypt")
	if p.domwhere == "" {
		t.Fatal("compound lost domwhere")
	}
	if !strings.Contains(p.where, "OR") || !strings.Contains(p.where, "issuer") {
		t.Fatalf("compound where = %q", p.where)
	}
	// two domains: phase-1 intersects cert_index sets on certs_dom
	p = parseQuery("a.com b.com")
	if !strings.Contains(p.domwhere, "cert_index IN (SELECT") {
		t.Fatalf("multi-domain domwhere = %q", p.domwhere)
	}
	// selective term makes compound single-phase
	p = parseQuery("a.com fp:abc123")
	if !p.single {
		t.Fatal("fp: term should make compound single-phase")
	}
	// names: swallows its whole remainder before term splitting
	p = parseQuery("names:a.com")
	if !p.names {
		t.Fatal("names: should still parse as names query")
	}
}

func TestParseQuerySuffixCoversApex(t *testing.T) {
	// %.github.com keeps the certs-side predicate for phase-2 row
	// suppression AND gains the certs_dom range for phase-1.
	p := parseQuery("%.github.com")
	if p.where == "" || len(p.args) == 0 {
		t.Fatal("suffix query lost its certs-side predicate")
	}
	if p.domwhere == "" {
		t.Fatal("suffix query has no domwhere")
	}
}

func TestParseQueryHosts(t *testing.T) {
	cases := []struct {
		q        string
		wantHost bool
		dom      string
		subsOnly bool
		wantErr  bool
	}{
		{"hosts:example.com", true, "example.com", false, false},
		{"hosts:%.example.com", true, "example.com", true, false},
		{"hosts:*.example.com", true, "example.com", true, false},
		{"hosts:EXAMPLE.com", true, "example.com", false, false},
		{"hosts:", false, "", false, true},
		{"hosts:com", false, "", false, true},         // no dot
		{"hosts:x*.com", false, "", false, true},      // mid-label wildcard
		{"hosts:ntldstats.*", false, "", false, true}, // cross-tld wildcard regression
		{"hosts:-bad.com", false, "", false, true},    // leading hyphen
		{"hosts:bad-.com", false, "", false, true},    // trailing hyphen
		{"hosts:a b.com", false, "", false, true},     // space
		{"example.com", false, "", false, false},      // not a hosts query
	}
	for _, c := range cases {
		p := parseQuery(c.q)
		if p.hosts != c.wantHost {
			t.Fatalf("%q: hosts=%v want %v", c.q, p.hosts, c.wantHost)
		}
		if !c.wantHost {
			continue
		}
		if c.wantErr {
			if p.hostDom != "" {
				t.Fatalf("%q: hostDom %q set on error path", c.q, p.hostDom)
			}
			if p.hosts {
				t.Fatalf("%q: error path must not enter hosts execution", c.q)
			}
			continue
		}
		if p.hostDom != c.dom || p.hostSubsOnly != c.subsOnly {
			t.Fatalf("%q: got dom=%q subsOnly=%v want %q/%v", c.q, p.hostDom, p.hostSubsOnly, c.dom, c.subsOnly)
		}
	}
}

func TestValidDomainLabels(t *testing.T) {
	if validDomainLabels("") || validDomainLabels("-x.com") || validDomainLabels("x-.com") ||
		validDomainLabels("x..com") || validDomainLabels("x_y.com") || validDomainLabels("X.com") {
		t.Fatal("invalid labels accepted")
	}
	if !validDomainLabels("example.com") || !validDomainLabels("xn--nxasmq6b.example.com") || !validDomainLabels("x-y.example.co.uk") {
		t.Fatal("valid labels rejected")
	}
}

func TestWildcardParent(t *testing.T) {
	cases := map[string]string{
		"x.example.com":    "*.example.com",
		"a.b.example.com":  "*.b.example.com",
		"x.github.io":      "", // parent is a private public suffix
		"x.co.uk":          "", // parent is a public suffix
		"x.example.co.uk":  "*.example.co.uk",
		"example.com":      "", // parent would be a bare TLD
		"com":              "", // no dot
		"-bad.example.com": "", // invalid labels
		"x..example.com":   "", // empty label
		"*.example.com":    "", // wildcard input itself is invalid LDH
	}
	for in, want := range cases {
		if got := wildcardParent(in); got != want {
			t.Fatalf("wildcardParent(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHeadFootTemplatesExecuteWithBothStructs(t *testing.T) {
	// regression: headTpl references fields across both data structs -
	// a missing field silently truncates output mid-<script>, hiding all
	// page content inside the unclosed tag.
	var b strings.Builder
	if err := headTpl.Execute(&b, formData{}); err != nil {
		t.Fatalf("headTpl formData: %v", err)
	}
	if !strings.Contains(b.String(), "</script>") {
		t.Fatal("headTpl formData output lacks </script> - truncated")
	}
	if strings.Contains(b.String(), "q'|'") {
		t.Fatal("headTpl JS has broken concatenation q'|' - syntax error")
	}
	b.Reset()
	if err := headTpl.Execute(&b, formData{Query: "x", Base: "/ct/", Dedup: "1", Noexp: true, Wc: "*.x.com"}); err != nil {
		t.Fatalf("headTpl full formData: %v", err)
	}
	b.Reset()
	if err := footTpl.Execute(&b, footData{}); err != nil {
		t.Fatalf("footTpl zero footData: %v", err)
	}
	if !strings.HasSuffix(strings.TrimSpace(b.String()), "</div>") {
		t.Fatal("footTpl output truncated")
	}
}

func TestCoveredUnion(t *testing.T) {
	// monitor [0,100) + crawler [50,200) union = 200; clamped to tree
	if got := coveredUnion([][2]int64{{50, 200}}, 100, 300); got != 200 {
		t.Fatalf("overlap union: got %d want 200", got)
	}
	// disjoint crawler range beyond monitor
	if got := coveredUnion([][2]int64{{150, 200}}, 100, 300); got != 150 {
		t.Fatalf("disjoint: got %d want 150", got)
	}
	// clamped at tree
	if got := coveredUnion([][2]int64{{0, 500}}, 100, 300); got != 300 {
		t.Fatalf("clamp: got %d want 300", got)
	}
	// no crawler: monitor only
	if got := coveredUnion(nil, 100, 300); got != 100 {
		t.Fatalf("monitor-only: got %d want 100", got)
	}
}

// --- link encoding regression tests -----------------------------------------
//
// The pivot/pagination links must survive the full round trip: template
// rendering -> html escaping -> browser request -> server-side URL decoding
// -> parseQuery. html/template contextually escapes interpolations in URL
// attributes exactly once, so values must be interpolated RAW; any
// pre-encoding (url.QueryEscape) double-encodes and the query parser sees
// percent garbage.

type anchor struct {
	href string
	text string
}

func extractAnchors(t *testing.T, htmlStr string) []anchor {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(htmlStr))
	if err != nil {
		t.Fatalf("parse html: %v", err)
	}
	var out []anchor
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			var a anchor
			for _, attr := range n.Attr {
				if attr.Key == "href" {
					a.href = attr.Val
				}
			}
			if n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
				a.text = n.FirstChild.Data
			}
			if a.href != "" {
				out = append(out, a)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// searchLinkQuery extracts the decoded q parameter of an internal search
// link. This is exactly what the server sees after the browser's request
// is decoded once.
func searchLinkQuery(t *testing.T, href string) (q string, vals url.Values, ok bool) {
	t.Helper()
	u, err := url.Parse(strings.ReplaceAll(href, "&amp;", "&"))
	if err != nil {
		t.Fatalf("href %q does not parse: %v", href, err)
	}
	vals = u.Query()
	if !strings.Contains(u.Path, "search") {
		return "", vals, false
	}
	return vals.Get("q"), vals, true
}

func TestCertTplPivotLinksRoundTrip(t *testing.T) {
	// hostile-but-realistic field values covering colon, spaces,
	// apostrophe, plus, ampersand, hash, equals and literal percent
	cn := `plus+amp&hash#eq=pct%.example.com` // no spaces: raw pivot value
	org := `Let's Encrypt & Co.`              // spaces: quoted pivot value
	issuer := `/C=US/O=Let's Encrypt/CN=R11`  // slashes, equals, apostrophe, spaces
	aki := "keyid:aa:bb:cc:dd"
	ski := "keyid:11:22:33:44"
	serial := "03:ab:cd"
	data := map[string]any{
		"Base": "/ct/", "Err": "", "Candidates": nil,
		"Index": uint64(42), "Seen": "2026-01-02 15:04:05 UTC",
		"NotBefore": uint64(1700000000), "NotAfter": uint64(1800000000),
		"CN": cn, "O": org, "L": "", "ST": "", "C": "US", "OU": "",
		"Email": "", "NamesPretty": cn, "SAN": cn, "Serial": serial,
		"Fingerprint": "AA:BB", "SigAlg": "SHA256-RSA",
		"Names": []string{cn, "*.example.com"},
		"AKI":   aki, "SKI": ski, "AIA": "", "KU": "", "EKU": "",
		"BC": "", "CP": "", "SCT": "",
		"TLD": "com", "RootDomain": "example.com",
		"CertLink": "https://log.example.com/ct/v1/get-entries?start=1&end=1",
		"Issuer":   issuer,
	}
	var b strings.Builder
	if err := certTpl.Execute(&b, data); err != nil {
		t.Fatalf("render certTpl: %v", err)
	}
	links := extractAnchors(t, b.String())

	// expected decoded q values for the pivots that must exist
	want := map[string]string{
		"cn":     "cn:" + cn,
		"o":      `o:"` + org + `"`,
		"serial": "serial:" + serial,
		"aki":    "aki:" + aki,
		"ski":    "ski:" + ski,
		"issuer": `issuer:"` + issuer + `"`,
		"root":   "example.com",
		"name1":  cn,
		"name2":  "*.example.com",
	}
	found := map[string]string{}
	for _, a := range links {
		q, _, ok := searchLinkQuery(t, a.href)
		if !ok {
			continue // cert_link external, back-to-search link
		}
		switch {
		case strings.HasPrefix(q, "cn:"):
			found["cn"] = q
		case strings.HasPrefix(q, "o:"):
			found["o"] = q
		case strings.HasPrefix(q, "serial:"):
			found["serial"] = q
		case strings.HasPrefix(q, "aki:"):
			found["aki"] = q
		case strings.HasPrefix(q, "ski:"):
			found["ski"] = q
		case strings.HasPrefix(q, "issuer:"):
			found["issuer"] = q
		case q == "example.com":
			found["root"] = q
		case q == cn:
			found["name1"] = q
		case q == "*.example.com":
			found["name2"] = q
		}
	}
	for k, w := range want {
		if found[k] == "" {
			t.Errorf("pivot link %q not found in rendered page", k)
			continue
		}
		if found[k] != w {
			t.Errorf("pivot %q decodes to %q, want %q", k, found[k], w)
		}
	}

	// representative pivots must also survive parseQuery with correct
	// predicate arguments - the generated links use quoting which the
	// parser must understand
	if p := parseQuery(want["issuer"]); p.args == nil || len(p.args) != 1 || p.args[0] != issuer {
		t.Errorf("parseQuery(%q) args = %v, want [%q]", want["issuer"], p.args, issuer)
	}
	if p := parseQuery(want["o"]); len(p.args) != 1 || p.args[0] != org {
		t.Errorf("parseQuery(%q) args = %v, want [%q]", want["o"], p.args, org)
	}
	if p := parseQuery(want["cn"]); len(p.args) != 1 || p.args[0] != cn {
		t.Errorf("parseQuery(%q) args = %v, want [%q]", want["cn"], p.args, cn)
	}
}

func TestFootTplNextLinkRoundTrip(t *testing.T) {
	fd := footData{
		Kind: "issuer", Count: 250, HaveNext: true,
		NextAfter: 12345, NextDom: `weird+dom&ain%.example.com`,
		Elapsed: "1.5s", Query: `issuer:"Let's Encrypt"`,
		Page: 2, PrevOK: true, NextPage: 3,
		Dedup: "1", Noexp: true, Wc: "*.example.com",
	}
	var b strings.Builder
	if err := footTpl.Execute(&b, fd); err != nil {
		t.Fatalf("render footTpl: %v", err)
	}
	var nextHref string
	for _, a := range extractAnchors(t, b.String()) {
		if strings.Contains(a.text, "next") {
			nextHref = a.href
		}
	}
	if nextHref == "" {
		t.Fatal("no next-page link rendered")
	}
	_, vals, ok := searchLinkQuery(t, nextHref)
	if !ok {
		t.Fatalf("next link %q is not a search link", nextHref)
	}
	checks := map[string]string{
		"q":      `issuer:"Let's Encrypt"`,
		"after":  "12345",
		"afterd": `weird+dom&ain%.example.com`,
		"page":   "3",
		"dedup":  "1",
		"noexp":  "1",
		"wc":     "*.example.com",
	}
	for k, w := range checks {
		if got := vals.Get(k); got != w {
			t.Errorf("param %q = %q, want %q", k, got, w)
		}
	}
}

func TestParseQuerySingleQuotedTerm(t *testing.T) {
	// a single quoted operator term must reach the operator without the
	// literal quote characters - splitTerms strips them but parseQuery
	// only consulted splitTerms for multi-term input
	cases := []struct {
		q    string
		arg  string
		kind string
	}{
		{`issuer:"Let's Encrypt"`, "Let's Encrypt", "issuer"},
		{`o:"Example Company Inc"`, "Example Company Inc", "subject O"},
		{`cn:"my service"`, "my service", "subject CN"},
		{`issuer:"Let's Encrypt, Inc."`, "Let's Encrypt, Inc.", "issuer"},
	}
	for _, c := range cases {
		p := parseQuery(c.q)
		if len(p.args) != 1 || p.args[0] != c.arg {
			t.Errorf("parseQuery(%q) args = %v, want [%q]", c.q, p.args, c.arg)
		}
	}
	// unquoted free-text merging still works as before
	if p := parseQuery(`issuer:Let's Encrypt`); len(p.args) != 1 || p.args[0] != "Let's Encrypt" {
		t.Errorf("unquoted issuer merge broke: args = %v", p.args)
	}
	// compound queries keep working, quoted operator term inside
	p := parseQuery(`example.com issuer:"Let's Encrypt"`)
	if len(p.args) == 0 {
		t.Fatalf("compound parse lost args: %+v", p)
	}
	hasIssuer := false
	for _, a := range p.args {
		if a == "Let's Encrypt" {
			hasIssuer = true
		}
	}
	if !hasIssuer {
		t.Errorf("compound issuer arg missing/deformed: %v", p.args)
	}
	// documented limitation: embedded literal double quotes are stripped
	// by qhref when whitespace is present (the grammar has no quote
	// escape) - an O of `Say "Hi" Inc` pivots as `o:"Say Hi Inc"`
	if got := qhref("o:", `Say "Hi" Inc`); strings.Contains(got, `\"Hi\"`) {
		t.Errorf("qhref keeps embedded quotes - grammar cannot parse them: %q", got)
	}
}

func TestLogsHandler(t *testing.T) {
	// deterministic /logs coverage without network or ClickHouse:
	// operator/sth caches are injected, positions come from a temp
	// recovery file, crawler state from a temp dir
	dir := t.TempDir()
	idx := `{"log.test.example/op2026": 800, "dead.example.net/x": 5, "zero.test.example/z": 0}`
	if err := os.WriteFile(dir+"/ct_index.json", []byte(idx), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := dir + "/crawl"
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// crawler covers [700,900) - union with monitor [0,800) = [0,900) = 90%
	st := `{"log":"https://log.test.example/op2026","done":[{"start":700,"end":900}],"entry_type":"precert"}`
	if err := os.WriteFile(stateDir+"/test.state", []byte(st), 0o600); err != nil {
		t.Fatal(err)
	}

	oldIdx, oldCrawl := *flagCTIndex, *flagCrawlState
	*flagCTIndex, *flagCrawlState = dir+"/ct_index.json", stateDir
	t.Cleanup(func() { *flagCTIndex, *flagCrawlState = oldIdx, oldCrawl })

	opCache.Lock()
	opCache.at = time.Now()
	opCache.ursl = map[string]logMeta{"log.test.example/op2026": {op: "TestOp", desc: "TestOp testlog2026"}}
	opCache.Unlock()
	t.Cleanup(func() {
		opCache.Lock()
		opCache.at = time.Time{}
		opCache.ursl = nil
		opCache.Unlock()
	})
	sthCache.Lock()
	sthCache.at = time.Now()
	sthCache.entries = map[string]sthInfo{"log.test.example/op2026": {1000, "rfc6962"}, "zero.test.example/z": {1000, "static-ct"}}
	sthCache.errs = map[string]string{"dead.example.net/x": "no get-sth/checkpoint response"}
	sthCache.Unlock()
	t.Cleanup(func() {
		sthCache.Lock()
		sthCache.at = time.Time{}
		sthCache.entries = nil
		sthCache.errs = nil
		sthCache.Unlock()
	})

	req := httptest.NewRequest("GET", "/logs", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	logsHandler(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	var entries []logEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("%d entries, want 3", len(entries))
	}
	// dead log sorts within its group by lag/health; find entries by URL
	byURL := map[string]logEntry{}
	for _, e := range entries {
		byURL[e.URL] = e
	}
	live := byURL["log.test.example/op2026"]
	if live.Operator != "TestOp" {
		t.Errorf("operator %q, want TestOp", live.Operator)
	}
	// SthOK is json:"-" by design - tree size presence is the observable signal
	if live.TreeSize != 1000 {
		t.Errorf("tree size %d, want 1000", live.TreeSize)
	}
	if live.Lag != 200 {
		t.Errorf("lag %d, want 200", live.Lag)
	}
	if live.Coverage != "80.0%" {
		t.Errorf("coverage %q, want 80.0%%", live.Coverage)
	}
	if live.TrueCov != "90.0%" {
		t.Errorf("true coverage %q, want 90.0%%", live.TrueCov)
	}
	if live.CoveragePct == nil || *live.CoveragePct != 80.0 {
		t.Errorf("coverage pct %v, want numeric 80.0", live.CoveragePct)
	}
	if live.TrueCovPct == nil || *live.TrueCovPct != 90.0 {
		t.Errorf("true coverage pct %v, want numeric 90.0", live.TrueCovPct)
	}
	zero := byURL["zero.test.example/z"]
	if zero.CoveragePct == nil || *zero.CoveragePct != 0 {
		t.Errorf("measured zero coverage missing or wrong: %v", zero.CoveragePct)
	}
	dead := byURL["dead.example.net/x"]
	if dead.TreeSize != 0 {
		t.Errorf("dead log tree size %d, want 0", dead.TreeSize)
	}
	if dead.ProbeErr == "" {
		t.Error("dead log should carry the probe error")
	}
	if dead.CoveragePct != nil || dead.TrueCovPct != nil {
		t.Error("failed probe must not publish numeric coverage")
	}

	// missing recovery file renders the no-data page, not an error
	*flagCTIndex = dir + "/nonexistent.json"
	rec2 := httptest.NewRecorder()
	logsHandler(rec2, httptest.NewRequest("GET", "/logs", nil))
	if rec2.Code != 200 {
		t.Fatalf("missing-file status %d", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), "no ct_index data") {
		t.Error("missing recovery file should render the no-data note")
	}
}
