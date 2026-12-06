// ctsearch - crt.sh-style web UI over certstream.certs in ClickHouse.
// Read-only; deploy behind a reverse proxy that terminates TLS + auth.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"golang.org/x/net/publicsuffix"
)

//go:embed openapi.yaml
var openapiSpec string

var (
	flagListen     = flag.String("listen", "127.0.0.1:8088", "listen address")
	flagDSN        = flag.String("clickhouse-dsn", "127.0.0.1:9000", "clickhouse host:port (native protocol)")
	flagDB         = flag.String("clickhouse-db", "certstream", "clickhouse database")
	flagTable      = flag.String("clickhouse-table", "certs", "clickhouse table")
	flagIdxTable   = flag.String("clickhouse-idx-table", "certs_idx", "cert_index->domain lookup table (empty = direct scan)")
	flagDomTable   = flag.String("clickhouse-dom-table", "certs_dom", "domain_rev->(domain,cert_index) table ordered by domain_rev (empty = disabled)")
	flagUser       = flag.String("clickhouse-user", "ctscan", "clickhouse user")
	flagCHPassFile = flag.String("clickhouse-password-file", "", "file containing the clickhouse password")
	flagCHPass     = flag.String("clickhouse-password", "", "clickhouse password")
	flagBase       = flag.String("base", "/ct/", "URL base path the app is mounted under")
	flagCTIndex    = flag.String("ct-index-file", "/var/lib/certstream/ct_index.json", "certstream-server recovery file for /logs coverage page")
	flagCrawlState = flag.String("crawler-state-dir", "/var/lib/crawler/state", "directory with certcrawler *.state files for true-coverage merge")
	flagLimit      = flag.Int("limit", 100, "rows per page")
	flagQTimeout   = flag.Duration("query-timeout", 285*time.Second, "per-query timeout - keep under the proxy read timeout so errors render")
)

var chConn driver.Conn
var base string

type row struct {
	Index       uint64
	Seen        time.Time
	NotBefore   uint64
	NotAfter    uint64
	CN          string
	Domain      string
	Serial      string
	O           string
	Hostnames   string
	Issuer      string
	Names       []string // hostnames decoded - filled only for JSON output
	Hl          []string // literal fragments to <mark> in Hostnames/CN
	Fingerprint string
	CertLink    string
	AKI         string
	SigAlg      string
}

type formData struct {
	Query, Base string
	Dedup       string
	Noexp       bool
	Watch       bool
	// Wc only carries a value on wildcard-fallback result pages; empty on
	// plain pages - headTpl's cursor JS must tolerate both structs.
	Wc string
}

type resultPage struct {
	Query string
	Err   string
	Base  string
}

// --- query parsing ---------------------------------------------------------

type parsed struct {
	where string
	args  []any
	kind  string
	// single marks predicates whose match set is inherently small (point
	// lookups on bloom-indexed columns or the domain PK). Those run as one
	// query - ORDER BY + LIMIT uses a bounded heap - instead of the
	// two-phase index-then-fetch dance, which would scan the same granules
	// twice.
	single bool
	// names marks distinct-name aggregation queries (names:x) answered by
	// GROUP BY domain on certs_idx.
	names bool
	// p1where/p1args optionally give a domain-only predicate evaluated
	// against certs_idx in phase 1. The narrow (cert_index, domain) table
	// is ~3x cheaper to scan than the wide certs table, and its sort order
	// lets ORDER BY cert_index early-terminate at the LIMIT. Only set for
	// two-phase queries whose predicate touches domain columns alone.
	p1where string
	p1args  []any
	// domwhere/domargs give the equivalent predicate on certs_dom, which
	// is ordered by domain_rev: suffix scopes turn into prefix ranges and
	// seek instead of scanning. Takes precedence over p1where when the
	// dom table is configured.
	domwhere string
	domargs  []any
	// p2where/p2args optionally replace where for the phase-2 row
	// re-application. Domain-scope queries keep where = root_domain = ?
	// (bloom-pruned fallback phase 1) but must filter phase-2 rows by the
	// exact domain predicate - a bare subdomain like www.x.com has no
	// root_domain value and would return empty otherwise.
	p2where string
	p2args  []any
	// hosts marks per-hostname inventory queries (hosts:x). hostDom is
	// the normalized scope domain; hostSubsOnly excludes the apex row
	// (hosts:%.x form). The execution path is separate from names -
	// dom_stats-backed when the backfill readiness marker exists, with
	// a live GROUP BY fallback over certs otherwise.
	hosts        bool
	hostDom      string
	hostSubsOnly bool
	// bareName is set for unqualified bare-hostname queries (kind
	// 'domain + subdomains') - the only queries eligible for the
	// wildcard-parent fallback.
	bareName string
}

func likeEsc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// normKeyID normalizes a key-identifier search term into the stored
// "keyid:aa:bb:cc" form. Input may carry a "keyid:" prefix, colons,
// dashes or spaces, or be bare hex; non-hex leftovers make it invalid.
func normKeyID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "keyid:")
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			sb.WriteRune(r)
		case r == ':' || r == '-' || r == ' ':
		default:
			return ""
		}
	}
	h := sb.String()
	if len(h) == 0 || len(h)%2 != 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("keyid:")
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// hlTerms extracts the literal fragments of a name-pattern predicate for
// display highlighting - the text between %/* wildcards, un-escaped.
// Only name-ish kinds produce terms: fingerprint/serial/idx hits would
// mark unrelated columns. Reversed certs_dom args never match display
// text and are harmless leftovers in the list.
func hlTerms(pq parsed) []string {
	switch pq.kind {
	case "name substring", "name suffix", "name pattern",
		"domain + subdomains", "subdomain names", "TLD suffix",
		"root domain", "distinct names":
	default:
		return nil
	}
	var terms []string
	seen := map[string]bool{}
	for _, a := range pq.args {
		s, ok := a.(string)
		if !ok {
			continue
		}
		s = strings.ReplaceAll(s, `\\`, "\x00")
		s = strings.ReplaceAll(s, `\%`, "\x01")
		for _, frag := range strings.FieldsFunc(s,
			func(r rune) bool { return r == '%' || r == '*' }) {
			frag = strings.Trim(frag, ". ")
			frag = strings.ReplaceAll(frag, "\x00", `\`)
			frag = strings.ReplaceAll(frag, "\x01", "%")
			if len(frag) >= 2 && !seen[frag] {
				seen[frag] = true
				terms = append(terms, frag)
			}
		}
	}
	return terms
}

// hlText escapes s and wraps every case-insensitive occurrence of any
// term in <mark>. Overlapping ranges merge into one mark.
func hlText(s string, terms []string) template.HTML {
	if len(terms) == 0 || s == "" {
		return template.HTML(template.HTMLEscapeString(s))
	}
	low := strings.ToLower(s)
	marks := make([]bool, len(s))
	for _, t := range terms {
		tl := strings.ToLower(t)
		for off := 0; off+len(tl) <= len(low); {
			i := strings.Index(low[off:], tl)
			if i < 0 {
				break
			}
			for j := off + i; j < off+i+len(tl); j++ {
				marks[j] = true
			}
			off += i + len(tl)
		}
	}
	var sb strings.Builder
	for i := 0; i < len(s); {
		marked := marks[i]
		if marked {
			sb.WriteString("<mark>")
		}
		j := i
		for j < len(s) && marks[j] == marked {
			j++
		}
		sb.WriteString(template.HTMLEscapeString(s[i:j]))
		if marked {
			sb.WriteString("</mark>")
		}
		i = j
	}
	return template.HTML(sb.String())
}

// parseQuery maps crt.sh-style queries onto the certs schema:
//
//	%.example.com   names ending in .example.com (any depth, incl. *.example.com)
//	example.com     exact identity "example.com" in SAN/CN set
//	fp:<hex>        fingerprint match
//	serial:<n>      serial number match
//	cn:<name>       subject CN exact match
//	idx:<n> / <n>   cert_index
func parseQuery(q string) parsed {
	q = strings.TrimSpace(q)
	low := strings.ToLower(q)

	// names: swallows its whole remainder as a sub-filter - it cannot
	// compound with siblings, so check it before term splitting.
	if strings.HasPrefix(low, "names:") {
		return namesQuery(strings.TrimSpace(q[6:]))
	}
	// hosts: likewise - a zone inventory cannot compound with filters.
	if strings.HasPrefix(low, "hosts:") {
		return hostsQuery(strings.TrimSpace(q[6:]))
	}
	// compound query: space-separated terms AND together. A domain term
	// supplies the phase-1 index path; every term's exact predicate is
	// re-applied in phase 2. Without this, "a.com issuer:X" was silently
	// parsed as one giant domain literal. Values containing spaces need
	// double quotes: issuer:"Let's Encrypt".
	terms := splitTerms(q)
	if len(terms) > 1 {
		var ps []parsed
		for _, t := range terms {
			p := parseQuery(t)
			if p.names {
				return parsed{where: `1 = 0`, kind: "names: cannot be combined with other terms", single: true}
			}
			ps = append(ps, p)
		}
		return combineParsed(ps)
	}
	// a single term is parsed from q verbatim below, but splitTerms is
	// where quotes are stripped: issuer:"Let's Encrypt" must reach the
	// operator as Let's Encrypt, not with literal quote characters.
	// No recursion - the dequoted form is a fixed point of splitTerms.
	if len(terms) == 1 && terms[0] != q {
		q = terms[0]
		low = strings.ToLower(q)
	}

	switch {
	case strings.HasPrefix(low, "fp:") || strings.HasPrefix(low, "fingerprint:"):
		v := q[strings.Index(q, ":")+1:]
		return parsed{where: `fingerprint = ?`, args: []any{v}, kind: "fingerprint", single: true}
	case strings.HasPrefix(low, "serial:"):
		return parsed{where: `serial_number = ?`, args: []any{q[7:]}, kind: "serial", single: true}
	case strings.HasPrefix(low, "cn:"):
		return parsed{where: `cn = ?`, args: []any{q[3:]}, kind: "subject CN", single: true}
	case strings.HasPrefix(low, "idx:"):
		n, _ := strconv.ParseUint(q[4:], 10, 64)
		return idxPred(n)
	case strings.HasPrefix(low, "domain:"):
		// explicit root_domain field search: matches the eTLD+1 value
		// literally. When the input is itself a valid eTLD+1,
		// root_domain(d)=X is exactly domScope(X) - certs_dom can find the
		// cert indexes and phase 2 re-applies root_domain = ? verbatim.
		// Otherwise (public suffix like co.uk, or a deeper name) the
		// scopes differ, so phase 1 falls back to the certs bloom index.
		v := strings.ToLower(strings.TrimSpace(q[7:]))
		p := parsed{where: `root_domain = ?`, args: []any{v}, kind: "root domain", p2where: `root_domain = ?`, p2args: []any{v}}
		if e1, err := publicsuffix.EffectiveTLDPlusOne(v); err == nil && e1 == v {
			p.domwhere, p.domargs = domScope(v)
		}
		return p
	case strings.HasPrefix(low, "issuer:"):
		// substring match on the issuer DN ("/C=US/O=Let's Encrypt/CN=R11")
		// - case-insensitive like crt.sh's CA search. Rows whose issuer was
		// never recorded (pre-column data or CA not logged to CT) keep
		// issuer='' and are not reachable this way.
		v := strings.TrimSpace(q[7:])
		if v == "" {
			return parsed{where: `1 = 0`, kind: "issuer", single: true}
		}
		return parsed{where: `positionCaseInsensitive(issuer, ?) > 0`, args: []any{v}, kind: "issuer"}
	case strings.HasPrefix(low, "eku:"):
		// extended_key_usage purpose filter - substring match on the
		// comma-separated EKU list ("serverAuth, clientAuth"). Rows
		// predating the parser change carry '' and are unreachable.
		v := strings.TrimSpace(q[4:])
		if v == "" {
			return parsed{where: `1 = 0`, kind: "extended key usage", single: true}
		}
		return parsed{where: `positionCaseInsensitive(extended_key_usage, ?) > 0`, args: []any{v}, kind: "extended key usage"}
	case strings.HasPrefix(low, "aki:"):
		// authority_key_identifier: the signing CA's key id. Accepts hex
		// with or without "keyid:"/colons, normalized to the stored
		// "keyid:aa:bb:.." form. Full scan - every cert carries an aki.
		v := normKeyID(q[4:])
		if v == "" {
			return parsed{where: `1 = 0`, kind: "authority key id", single: true}
		}
		return parsed{where: `authority_key_identifier = ?`, args: []any{v}, kind: "authority key id"}
	case strings.HasPrefix(low, "ski:"):
		// subject_key_identifier: this cert's own key id. Mostly unique per
		// cert, but shared by reissued certs on the same key.
		v := normKeyID(q[4:])
		if v == "" {
			return parsed{where: `1 = 0`, kind: "subject key id", single: true}
		}
		return parsed{where: `subject_key_identifier = ?`, args: []any{v}, kind: "subject key id"}
	case strings.HasPrefix(low, "c:"):
		// subject country code - exact match, any case in input
		return parsed{where: `upper(c) = ?`, args: []any{strings.ToUpper(strings.TrimSpace(q[2:]))}, kind: "subject C"}
	case strings.HasPrefix(low, "o:"), strings.HasPrefix(low, "ou:"),
		strings.HasPrefix(low, "st:"), strings.HasPrefix(low, "l:"):
		// subject DN components - case-insensitive substring like issuer:
		col := low[:strings.Index(low, ":")]
		v := q[strings.Index(q, ":")+1:]
		return parsed{where: `positionCaseInsensitive(` + col + `, ?) > 0`, args: []any{v}, kind: "subject " + strings.ToUpper(col)}
	case strings.HasPrefix(low, "ca:"), low == "ca":
		// basic_constraints CA flag - CA certs logged to CT (intermediates).
		// ca:0 inverts to leaf-only.
		if off := q[strings.Index(q, ":")+1:]; off == "0" || off == "false" || off == "no" {
			return parsed{where: `basic_constraints != 'CA:TRUE'`, kind: "not CA"}
		}
		return parsed{where: `basic_constraints = 'CA:TRUE'`, kind: "CA certs"}
	case low == "selfsigned", low == "selfsigned:":
		// aggregated holds the subject DN in the same /C=../O=../CN=..
		// slash form as issuer - equality means the cert signed itself.
		// issuer='' means unknown, so it is excluded explicitly.
		return parsed{where: `issuer != '' AND issuer = aggregated`, kind: "self-signed"}
	case strings.HasPrefix(low, "selfsigned:"):
		return parsed{where: `1 = 0`, kind: "selfsigned: takes no value - it already means issuer = subject", single: true}
	case low == "wildcard", low == "wildcard:":
		// SAN names literally starting with '*' - LIKE '*' is a literal
		// char in ClickHouse patterns, only %/_ are wildcards. p1where
		// lets the same predicate scan the narrow certs_idx table.
		return parsed{where: `domain LIKE '*%'`, kind: "wildcard names", p1where: `domain LIKE '*%'`}
	case strings.HasPrefix(low, "wildcard:"):
		// a trailing value is never honored - without this rejection it was
		// silently dropped and the query ran corpus-wide instead
		return parsed{where: `1 = 0`, kind: "wildcard: takes no value - zone-scope it as a separate term: example.com wildcard:", single: true}
	case low == "valid", low == "valid:":
		// valid right now: not_before <= t <= not_after. Unlike noexp this
		// also drops certs not yet valid.
		now := uint64(time.Now().Unix())
		return parsed{where: `not_before <= ? AND not_after >= ?`, args: []any{now, now}, kind: "currently valid"}
	case strings.HasPrefix(low, "valid:"):
		return parsed{where: `1 = 0`, kind: "valid: takes no value - use exp<nd / nb>nd for windowed validity", single: true}
	case strings.HasPrefix(low, "exp<"), strings.HasPrefix(low, "exp>"),
		strings.HasPrefix(low, "nb<"), strings.HasPrefix(low, "nb>"):
		// validity-window filters. exp<n>d = expires within n days,
		// exp>n>d = expires more than n days out, nb<n>d = issued within
		// n days. Bare integer values compare as epoch seconds.
		col := "not_after"
		rest := q[3:] // exp is 3 chars, keep the < /> operator for timeSpec
		if low[1] == 'b' {
			col, rest = "not_before", q[2:]
		}
		op, ts, ok := timeSpec(rest)
		if !ok {
			return parsed{where: `1 = 0`, kind: col + " filter", single: true}
		}
		return parsed{where: col + ` ` + op + ` ?`, args: []any{ts}, kind: col + " " + op + " " + rest[1:]}
	}

	if n, err := strconv.ParseUint(q, 10, 64); err == nil {
		return idxPred(n)
	}
	if isHex64(q) {
		return parsed{where: `fingerprint = ?`, args: []any{low}, kind: "fingerprint", single: true}
	}

	if strings.HasPrefix(q, "%.") || strings.HasPrefix(q, "*.") {
		suffix := strings.TrimPrefix(strings.TrimPrefix(q, "%."), "*.")
		if !strings.Contains(suffix, ".") {
			// bare TLD (%.de) - 'de' is a public suffix, never an eTLD+1,
			// so root_domain can't help. The tld column is mixed-convention
			// (old rows store the full public suffix, e.g. 'co.uk'), so
			// match endsWith(domain, '.de') directly - it also covers
			// multi-label suffixes like x.co.uk that tld='uk' would miss.
			sfx := "." + strings.ToLower(suffix)
			return parsed{where: `endsWith(domain, ?)`, args: []any{sfx}, kind: "TLD suffix", domwhere: `startsWith(domain_rev, ?)`, domargs: []any{revStr(sfx)}, p2where: `endsWith(domain, ?)`, p2args: []any{sfx}}
		}
		return suffixQuery(suffix)
	}
	if strings.HasPrefix(q, "%") || strings.HasPrefix(q, "*") {
		rest := q[1:]
		if strings.ContainsAny(rest, "%*") {
			// leading wildcard + more wildcards: substring match.
			// user-typed % and * stay wildcards; \ and _ are escaped
			pat := strings.ReplaceAll(strings.ToLower(rest), "*", "%")
			pat = strings.ReplaceAll(pat, `\`, `\\`)
			pat = strings.ReplaceAll(pat, `_`, `\_`)
			return parsed{where: `domain LIKE ?`, args: []any{"%" + pat}, kind: "name substring", p1where: `domain LIKE ?`, p1args: []any{"%" + pat}}
		}
		// plain leading wildcard: domain suffix - no PK prefix to seek on,
		// but as a reversed prefix it seeks on certs_dom
		return parsed{where: `domain LIKE ?`, args: []any{"%" + likeEsc(strings.ToLower(rest))}, kind: "name suffix", p1where: `endsWith(domain, ?)`, p1args: []any{strings.ToLower(rest)}, domwhere: `startsWith(domain_rev, ?)`, domargs: []any{revStr(strings.ToLower(rest))}}
	}
	if strings.ContainsAny(q, "%*") {
		// wildcard anywhere else: * and % are wildcards, _ and \ escape.
		// a literal prefix makes it a PK range scan (single phase);
		// a leading wildcard (handled above) stays two-phase.
		pat := strings.ReplaceAll(low, "*", "%")
		pat = strings.ReplaceAll(pat, `\`, `\\`)
		pat = strings.ReplaceAll(pat, `_`, `\_`)
		return parsed{where: `domain LIKE ?`, args: []any{pat}, kind: "name pattern", single: true}
	}
	// plain name: root_domain = ? covers apex + all subdomains (apex rows
	// have root_domain = themselves) - single bloom-indexed predicate.
	// An OR with domain = ? here would defeat granule pruning entirely.
	// two-phase: a bare domain can match millions of certs (example.com
	// style), so sorting whole rows in one pass blows up - phase-1 sorts
	// only cert_index UInt64s, phase-2 refetches the few display rows
	dw, da := domScope(low)
	return parsed{where: `root_domain = ?`, args: []any{low}, kind: "domain + subdomains", domwhere: dw, domargs: da, p2where: `domain = ? OR endsWith(domain, ?)`, p2args: []any{low, "." + low}, bareName: low}
}

// splitTerms tokenizes a compound query on whitespace, honoring double
// quotes for values containing spaces (issuer:"Let's Encrypt"). Quotes
// are stripped. After free-text prefixes (issuer:/o:/cn:/...) bare
// following words join the value - "issuer:Let's Encrypt" is one term -
// while tokens containing '.' or ':' start a new term.
func splitTerms(q string) []string {
	var raw []string
	var cur strings.Builder
	inQ := false
	flush := func() {
		if cur.Len() > 0 {
			raw = append(raw, cur.String())
			cur.Reset()
		}
	}
	for _, r := range q {
		switch {
		case r == '"':
			inQ = !inQ
		case (r == ' ' || r == '\t') && !inQ:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()

	freeText := map[string]bool{
		"issuer:": true, "o:": true, "ou:": true,
		"st:": true, "l:": true, "cn:": true,
	}
	var out []string
	for i := 0; i < len(raw); i++ {
		t := raw[i]
		if idx := strings.Index(t, ":"); idx > 0 && freeText[strings.ToLower(t[:idx+1])] {
			for i+1 < len(raw) && !strings.ContainsAny(raw[i+1], ".:") {
				t += " " + raw[i+1]
				i++
			}
		}
		out = append(out, t)
	}
	return out
}

// combineParsed merges individually parsed terms into one compound
// query. Terms split into two groups:
//
//   - domain terms (any domain/dom/p1/p2 predicate): "certs covering
//     these names" - display SAN rows matching ANY of them (OR), and
//     phase 1 intersects their cert_index sets via IN subqueries.
//   - other terms (issuer/aki/exp/...): cert-level filters ANDed onto
//     both display rows and the phase-1 set (single-flagged ones only
//     join phase 1 via a bounded IN subquery - an issuer: IN would
//     materialize hundreds of millions of indexes).
func combineParsed(ts []parsed) parsed {
	var domExact, other, doms, p1s, kinds []string
	var args, doma, p1a []any
	single := false
	for _, t := range ts {
		kinds = append(kinds, t.kind)
		single = single || t.single // one selective term bounds the intersection
		w, wa := t.where, t.args
		if t.p2where != "" {
			w, wa = t.p2where, t.p2args
		}
		isDom := t.domwhere != "" || t.p1where != "" || t.p2where != ""
		if isDom {
			domExact = append(domExact, "("+w+")")
		} else {
			other = append(other, "("+w+")")
		}
		args = append(args, wa...)
		// phase-1 candidates: domwhere, or p1where rewritten for the
		// dom table (certs_idx's domain column exists on certs_dom too)
		dw, da := t.domwhere, t.domargs
		if dw == "" {
			dw, da = t.p1where, t.p1args
		}
		if dw != "" {
			doms = append(doms, "("+dw+")")
			doma = append(doma, da...)
		}
		if t.p1where != "" {
			p1s = append(p1s, "("+t.p1where+")")
			p1a = append(p1a, t.p1args...)
		}
	}
	// phase-2 predicate: SAN rows match any domain term, every other term
	var ws []string
	if len(domExact) > 0 {
		ws = append(ws, "("+strings.Join(domExact, " OR ")+")")
	}
	ws = append(ws, other...)
	return parsed{where: strings.Join(ws, " AND "), args: args, kind: strings.Join(kinds, " + "), single: single, p1where: intersectIdx(p1s, p1a, flagIdxOr()), p1args: append([]any{}, p1a...), domwhere: intersectIdx(doms, doma, flagDomOr()), domargs: append([]any{}, doma...)}
}

// intersectIdx builds a phase-1 predicate from per-term predicates on a
// narrow lookup table (certs_dom or certs_idx). One term is a plain
// AND; several become "first term AND cert_index IN (SELECT ... rest)"
// so each extra term intersects the cert set rather than asking one row
// to match several domain predicates at once.
func intersectIdx(preds []string, args []any, tbl string) string {
	switch len(preds) {
	case 0:
		return ""
	case 1:
		return preds[0]
	}
	if tbl == "" {
		return preds[0]
	}
	var sb strings.Builder
	sb.WriteString(preds[0])
	for _, p := range preds[1:] {
		sb.WriteString(` AND cert_index IN (SELECT cert_index FROM ` + tbl + ` WHERE ` + p + `)`)
	}
	return sb.String()
}

// timeSpec parses "<30d"/">1735000000" style values for exp/nb filters.
// Returns the comparison operator and an epoch seconds bound: duration
// suffixes (d/h/w) are relative to now, bare ints are absolute epochs.
func timeSpec(rest string) (op string, ts uint64, ok bool) {
	if len(rest) < 2 || (rest[0] != '<' && rest[0] != '>') {
		return "", 0, false
	}
	op, val := string(rest[0]), rest[1:]
	mult := uint64(1)
	if len(val) > 0 {
		switch val[len(val)-1] {
		case 'd':
			mult, val = 86400, val[:len(val)-1]
		case 'h':
			mult, val = 3600, val[:len(val)-1]
		case 'w':
			mult, val = 604800, val[:len(val)-1]
		}
	}
	n, err := strconv.ParseUint(val, 10, 64)
	if err != nil {
		return "", 0, false
	}
	if mult > 1 {
		return op, uint64(time.Now().Unix()) + n*mult, true
	}
	return op, n, true
}

// idxPred builds the cert_index predicate. With the certs_idx lookup
// table the outer query only touches granules whose domain is one of the
// few SAN names of that cert (PK seek) instead of bloom-scanning every
// granule in the table.
func idxPred(n uint64) parsed {
	if idxTbl := flagIdxOr(); idxTbl != "" {
		w := fmt.Sprintf(
			`domain IN (SELECT domain FROM %s WHERE cert_index = %d) AND cert_index = %d`,
			idxTbl, n, n)
		return parsed{where: w, kind: "cert index", single: true}
	}
	return parsed{where: `cert_index = ?`, args: []any{n}, kind: "cert index", single: true}
}

// suffixQuery handles %.example.com - the root_domain bloom index skips
// granules, then a prefix match on the materialized reverse(domain)
// filters precisely. Matches crt.sh %.x semantics: the suffix itself
// plus names under it.
func suffixQuery(suffix string) parsed {
	suffix = strings.ToLower(suffix)
	// root_domain is always the last two labels, so the bloom prefilter
	// needs exactly one candidate: the last two labels of the suffix.
	// (rootCands' guessing misses for suffixes deeper than 3 labels.)
	root := suffix
	if i := strings.LastIndex(suffix, "."); i >= 0 {
		if j := strings.LastIndex(suffix[:i], "."); j >= 0 {
			root = suffix[j+1:]
		}
	}
	rev := likeEsc(revStr(suffix))
	where := `root_domain = ? AND ` +
		`(domain_rev = ? OR domain_rev LIKE ?)`
	args := []any{root, rev, rev + ".%"}
	// no p1where: rare suffixes early-terminate badly on certs_idx since it
	// is ordered by cert_index - a sparse match forces a full-table scan.
	// certs_dom's domain_rev ordering turns the suffix into a prefix range.
	dw, da := domScope(suffix)
	return parsed{where: where, args: args, kind: "subdomain names", domwhere: dw, domargs: da}
}

// namesQuery handles names:x - a domain-only predicate evaluated
// against certs (PK: domain). Boundary-aligned suffixes get a
// root_domain bloom prefilter: domains whose last two labels equal
// last2(sfx) are exactly the apex + subdomain set when sfx has 2
// labels, and a strict superset otherwise. Mid-label suffixes and
// substrings can't use it and stay column scans.
func namesQuery(sub string) parsed {
	s := strings.ToLower(strings.TrimSpace(sub))
	mk := func(w string, args ...any) parsed {
		return parsed{where: w, args: args, kind: "distinct names", names: true}
	}
	suffixPred := func(sfx string) parsed {
		// root_domain prefilter = eTLD+1 of the suffix: every name equal
		// to or under sfx shares that registrable domain. lastTwoLabels
		// was wrong whenever the last two labels are themselves a public
		// suffix (github.io, co.uk) - those can never be a root_domain,
		// so EffectiveTLDPlusOne is authoritative. Errors (sfx IS a
		// public suffix, or a bare TLD like 'de') mean no prefilter
		// exists and the domain column is scanned as-is.
		if e1, err := publicsuffix.EffectiveTLDPlusOne(sfx); err == nil {
			return mk(`root_domain = ? AND (domain = ? OR endsWith(domain, ?))`,
				e1, sfx, "."+sfx)
		}
		return mk(`domain = ? OR endsWith(domain, ?)`, sfx, "."+sfx)
	}
	switch {
	case s == "":
		return mk(`domain != ''`)
	case strings.HasPrefix(s, "%.") || strings.HasPrefix(s, "*."):
		return suffixPred(s[2:])
	case strings.HasPrefix(s, "%") || strings.HasPrefix(s, "*"):
		rest := s[1:]
		if strings.ContainsAny(rest, "%*") {
			pat := strings.ReplaceAll(rest, "*", "%")
			pat = strings.ReplaceAll(pat, `\`, `\\`)
			pat = strings.ReplaceAll(pat, `_`, `\_`)
			return mk(`domain LIKE ?`, "%"+pat)
		}
		return mk(`endsWith(domain, ?)`, rest)
	case strings.ContainsAny(s, "%*"):
		pat := strings.ReplaceAll(s, "*", "%")
		pat = strings.ReplaceAll(pat, `\`, `\\`)
		pat = strings.ReplaceAll(pat, `_`, `\_`)
		return mk(`domain LIKE ?`, pat)
	default:
		return suffixPred(s)
	}
}

// hostsQuery parses hosts:<scope> - per-hostname inventory of a zone.
// Accepted grammar: a plain domain (apex + all subdomains) or a
// %./​*.-prefixed domain (subdomains only, apex excluded). Everything
// else is rejected: mid-label wildcards, substring patterns, empty input.
// Labels must be valid LDH because the output is a per-name inventory
// where garbage input would only pollute pagination. IDN is punycode-only,
// same policy as every other query kind.
func hostsQuery(sub string) parsed {
	s := strings.ToLower(strings.TrimSpace(sub))
	err := func(msg string) parsed {
		// hosts stays false: the hosts execution path rebuilds its predicate from
		// hostDom rather than using where, so an error must not enter it - the
		// regular pipeline runs this as a 1=0 no-op and shows the message instead.
		return parsed{where: `1 = 0`, kind: "hosts: " + msg, single: true}
	}
	if s == "" {
		return err("empty scope - usage: hosts:example.com or hosts:%.example.com")
	}
	subsOnly := false
	if strings.HasPrefix(s, "%.") || strings.HasPrefix(s, "*.") {
		subsOnly = true
		s = s[2:]
	}
	if strings.ContainsAny(s, "%*?") || !validDomainLabels(s) {
		return err("invalid scope - plain domain or %.domain form only")
	}
	if !strings.Contains(s, ".") {
		return err("scope needs at least one dot (a TLD-only inventory is not a useful scan)")
	}
	return parsed{kind: "hostname inventory", hosts: true, hostDom: s, hostSubsOnly: subsOnly}
}

// validDomainLabels reports whether s is a dot-separated sequence of valid
// LDH labels: 1-63 chars each, letters/digits/hyphens, no leading or
// trailing hyphen. Punycode labels (xn--) pass as ordinary LDH.
func validDomainLabels(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// wildcardParent returns the one-level-up wildcard coverage candidate for
// name ("*.parent"), or "" when no valid candidate exists. TLS wildcards
// cover exactly one label, so only the immediate parent is meaningful.
// Skipped when the parent is itself a public suffix (per the PSL including
// the private section): x.github.io must not infer *.github.io, x.co.uk
// must not infer *.co.uk. Both name and parent must be valid LDH-label
// domains - the fallback never fires for malformed input.
func wildcardParent(name string) string {
	if !validDomainLabels(name) {
		return ""
	}
	i := strings.Index(name, ".")
	if i < 0 {
		return ""
	}
	parent := name[i+1:]
	if !validDomainLabels(parent) || !strings.Contains(parent, ".") {
		return ""
	}
	if ps, _ := publicsuffix.PublicSuffix(parent); ps == parent {
		// parent is itself a public suffix - a wildcard there would span
		// a registrable boundary and cannot be a valid certificate name
		return ""
	}
	return "*." + parent
}

// domScope builds the certs_dom predicate covering apex and all
// subdomains of d: the reversed name itself plus its "."-prefixed
// extension. Bounded ranges - no false positives from hyphenated
// lookalikes (moc.buhtig-x is outside both ranges).
func domScope(d string) (string, []any) {
	r := revStr(d)
	return `domain_rev = ? OR startsWith(domain_rev, ?)`, []any{r, r + "."}
}

// revStr reverses a domain string: "x.example.com" -> "moc.elpmaxe.x"
func revStr(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// rootCands returns the input and its first two label-stripped variants
// (each with at least two labels) - cheap guesses for the eTLD+1.
func rootCands(name string) []string {
	out := []string{}
	rest := name
	for i := 0; i < 3; i++ {
		if strings.Count(rest, ".") < 1 {
			break
		}
		out = append(out, rest)
		rest = rest[strings.Index(rest, ".")+1:]
	}
	return out
}

func placeholders(v []string) string {
	return strings.TrimSuffix(strings.Repeat("?,", len(v)), ",")
}

func phAny(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func toAnys(v []string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// --- http ------------------------------------------------------------------

var headTpl = template.Must(template.New("head").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ct search</title>
<style>
body{font-family:monospace;font-size:13px;margin:2em auto;padding:0 12px;max-width:1400px;box-sizing:border-box}
input[type=text]{width:50%;min-width:12em;font-family:monospace;font-size:14px;padding:4px;box-sizing:border-box}
.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%;margin-top:1em}
th,td{border:1px solid #999;padding:3px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#ddd}
td.opcell{font-weight:bold;background:#e8e8f0;white-space:nowrap}
tr:nth-child(even){background:#f4f4f4}
a{color:#005}
.err{color:#a00}
.hint{color:#666}
mark{background:#ffe066;padding:0 1px}
td.idx{white-space:nowrap}
#ld{margin:1em 0;padding:.5em .8em;background:#ffc;border:1px solid #cc6}
.spin{display:inline-block;width:12px;height:12px;border:2px solid #999;
border-top-color:#222;border-radius:50%;animation:sp .8s linear infinite;
vertical-align:-2px;margin-right:.4em}
@keyframes sp{to{transform:rotate(360deg)}}
#help{display:none}
#help:target{display:block;position:fixed;inset:0;background:rgba(0,0,0,.4);z-index:9}
#help .box{max-width:640px;margin:8vh auto;background:#fff;border:1px solid #666;
padding:1em 1.4em;max-height:80vh;overflow-y:auto;box-shadow:0 4px 18px #0005}
#help h4{margin:.2em 0 .6em}
#help table{border-collapse:collapse}
#help td{border:0;border-bottom:1px solid #ddd;padding:2px 8px 2px 0}
#help code{background:#eee;padding:0 3px;white-space:nowrap}
</style>
<base href="{{.Base}}"></head><body>
<div id="help"><div class="box">
<h4>query syntax <a href="#" onclick="location.hash='';return false" style="float:right;text-decoration:none" title="close">&times;</a></h4>
<table>
<tr><td><code>example.com</code></td><td>name + all subdomains</td></tr>
<tr><td><code>%.example.com</code></td><td>subdomains only (any depth)</td></tr>
<tr><td><code>% / *</code></td><td>wildcards anywhere: <code>foo%</code>, <code>%brand%</code>, <code>*.foo.*</code></td></tr>
<tr><td><code>a.com b.com</code></td><td>AND terms - certs covering both names; quote values with spaces: <code>issuer:"Let's Encrypt"</code></td></tr>
<tr><td><code>names:&lt;filter&gt;</code></td><td>distinct names matching a domain filter</td></tr>
<tr><td><code>hosts:&lt;domain&gt;</code></td><td>per-hostname inventory: certs, first/last seen, last expiry (no dedup/noexp)</td></tr>
<tr><td><code>domain:&lt;d&gt;</code></td><td>match the root_domain field (eTLD+1)</td></tr>
<tr><td><code>issuer:&lt;ca&gt;</code></td><td>issuer DN substring (case-insensitive)</td></tr>
<tr><td><code>aki: / ski:&lt;hex&gt;</code></td><td>authority / subject key id, any hex form</td></tr>
<tr><td><code>eku:&lt;purpose&gt;</code></td><td>extended key usage: serverAuth, clientAuth, codeSigning, ...</td></tr>
<tr><td><code>fp:&lt;sha256&gt;</code></td><td>fingerprint exact</td></tr>
<tr><td><code>serial:&lt;n&gt;</code></td><td>serial number</td></tr>
<tr><td><code>cn:&lt;name&gt;</code></td><td>subject CN exact</td></tr>
<tr><td><code>idx:&lt;n&gt;</code> / <code>&lt;n&gt;</code></td><td>cert_index</td></tr>
<tr><td><code>c: / o: / ou: / st: / l:</code></td><td>subject DN fields (c exact, rest substring)</td></tr>
<tr><td><code>ca:</code></td><td>CA certs only (<code>ca:0</code> = leaf only)</td></tr>
<tr><td><code>selfsigned:</code></td><td>issuer = subject</td></tr>
<tr><td><code>wildcard:</code></td><td>SAN is itself a wildcard name (<code>*.x</code>) - filter, not a scope; combine <code>example.com wildcard:</code></td></tr>
<tr><td><code>valid:</code></td><td>not_before &le; now &le; not_after</td></tr>
<tr><td><code>exp&lt;30d / exp&gt;90d</code></td><td>expiry window (d/h/w or epoch)</td></tr>
<tr><td><code>nb&lt;7d / nb&gt;30d</code></td><td>not_before window, same units</td></tr>
</table>
<p class="hint">
checkboxes: <b>dedup</b> folds precert/leaf pairs (and names: to eTLD+1) &middot;
<b>hide expired</b> drops not_after &lt; now.<br>
params: <code>output=json</code> NDJSON &middot; <code>limit=n</code> &middot;
<code>after=/afterd=</code> cursors &middot; <code>dedup=1</code> &middot; <code>noexp=1</code><br>
<a href="ca">ca-issuers</a> &middot; <a href="stats">stats</a> &middot; <a href="logs">logs</a> &middot; <a href="openapi.yaml">api</a>
</p>
</div></div>
<h3>ct search</h3>
<form method="get" action="search">
<input type="text" name="q" value="{{.Query}}" autofocus placeholder="example.com | %.example.com | issuer: | eku: | aki: | exp<30d ...">
<input type="submit" value="Search">
<label title="row searches: collapse precert/leaf pairs &#10;names: fold to registrable domains"><input type="checkbox" name="dedup" value="1"{{if .Dedup}} checked{{end}}> dedup</label>
<label title="keep the stream open and append new matches as they are ingested (SSE only)"><input type="checkbox" name="watch" value="1"{{if .Watch}} checked{{end}}> watch</label>
<label title="hide expired certificates"><input type="checkbox" name="noexp" value="1"{{if .Noexp}} checked{{end}}> hide expired</label>
<a href="#help" onclick="location.hash='help';return false" title="query syntax">[?]</a>
</form>
<p class="hint">combine terms with spaces: <code>example.com issuer:encrypt eku:serverAuth exp&lt;30d</code></p>
<script>
// cursor stack for prev-page navigation - cursors are forward-only, so
// each page's entry cursor is stashed under its page number, keyed by
// path + query.
(function(){
var u=new URL(location),q=u.searchParams.get('q');if(!q)return;
var p=parseInt(u.searchParams.get('page'))||1;
var k='ctcur:'+location.pathname+'|'+q+'|'+(u.searchParams.get('dedup')||'')+'|'+(u.searchParams.get('wc')||'')+'|'+(u.searchParams.get('noexp')||''),st=[];
try{st=JSON.parse(sessionStorage.getItem(k)||'[]')}catch(e){}
st[p]={a:u.searchParams.get('after')||'0',d:u.searchParams.get('afterd')||''};
st.length=p+1;
try{sessionStorage.setItem(k,JSON.stringify(st))}catch(e){}
})();
function goPrev(){
var u=new URL(location),q=u.searchParams.get('q'),p=parseInt(u.searchParams.get('page'))||1;
if(p<=1)return false;
var x='{{if .Dedup}}&dedup={{.Dedup}}{{end}}{{if .Noexp}}&noexp=1{{end}}{{if .Wc}}&wc={{.Wc}}{{end}}';
var v='search?q='+encodeURIComponent(q)+x+'&page='+(p-1);
if(p>2){
var c=null;
try{c=JSON.parse(sessionStorage.getItem('ctcur:'+location.pathname+'|'+q+'|'+(u.searchParams.get('dedup')||'')+'|'+(u.searchParams.get('wc')||'')+'|'+(u.searchParams.get('noexp')||''))||'[]')[p-1]}catch(e){}
if(c&&(+c.a>0||c.d)){v+='&after='+c.a;if(c.d)v+='&afterd='+encodeURIComponent(c.d)}
else{history.back();return false}
}
location.href=v;
return false}
</script><script>
document.addEventListener('keydown',function(e){
if(e.key=='/'&&!/input|textarea/i.test(document.activeElement.tagName)){
e.preventDefault();var q=document.querySelector('input[type=text]');if(q)q.focus()}});
</script>
<p class="hint">try:
<a href="search?q=example.com">example.com</a> &middot;
<a href="search?q=%25.example.com">%.example.com</a> &middot;
<a href="search?q=hosts%3Aexample.com">hosts:example.com</a> &middot;
<a href="search?q=issuer%3Aencrypt+exp%3C30d">issuer:encrypt exp&lt;30d</a> &middot;
<a href="search?q=wildcard%3A">wildcard:</a>
</p>`))

// issuerCN shortens an issuer DN for table display: the CN= component
// if present, else the last non-empty DN component.
func issuerCN(dn string) string {
	if dn == "" {
		return ""
	}
	for _, seg := range strings.Split(dn, "/") {
		if strings.HasPrefix(seg, "CN=") {
			return seg[3:]
		}
	}
	parts := strings.Split(strings.Trim(dn, "/"), "/")
	return parts[len(parts)-1]
}

var rowTpl = template.Must(template.New("row").Funcs(
	template.FuncMap{"ts": tsFormat, "hl": hlText, "issuerCN": issuerCN, "fphex": fphex}).Parse(`<tr>
<td class="idx"><a href="cert/{{.Index}}{{if .Fingerprint}}/{{fphex .Fingerprint}}{{end}}">{{.Index}}</a></td>
<td>{{.Seen.Format "2006-01-02"}}</td>
<td>{{ts .NotBefore}}</td>
<td>{{ts .NotAfter}}</td>
<td>{{hl .CN .Hl}}</td>
<td>{{hl .Hostnames .Hl}}</td>
<td>{{.Serial}}</td>
<td>{{.O}}</td>
<td class="hint">{{issuerCN .Issuer}}</td>
</tr>
`))

// nameRow is one row of a names: result - a distinct domain with the
// newest cert_index carrying it (linked to the cert page) and how many
// SAN rows that name appears in.
type nameRow struct {
	Domain       string
	Index        uint64
	Fingerprint  string // names: fp of the newest cert row; empty for hosts: (aggregate lacks it) - bare links hit collision disambiguation
	Count        uint64
	FirstSeen    time.Time // earliest insert carrying this name
	LastSeen     time.Time // hosts: latest insert carrying this name
	LastNotAfter uint64    // hosts: expiry of the longest-lived cert (unix s)
	Hosts        bool      // render the extended hosts: columns
	Example      string    // dedup mode: one folded name behind this eTLD+1
	Hl           []string  // literal fragments to <mark> in Domain/Example
}

var nameRowTpl = template.Must(template.New("nrow").Funcs(
	template.FuncMap{"hl": hlText, "ts": tsFormat, "fphex": fphex}).Parse(`<tr>
<td><a href="search?q={{.Domain}}">{{hl .Domain .Hl}}</a>{{if .Example}} <span class="hint">(e.g. {{hl .Example .Hl}})</span>{{end}}</td>
<td class="idx"><a href="cert/{{.Index}}{{if .Fingerprint}}/{{fphex .Fingerprint}}{{end}}">{{.Index}}</a></td>
<td>{{.Count}}</td>
<td class="hint">{{.FirstSeen.Format "2006-01-02"}}</td>
{{if .Hosts}}<td class="hint">{{.LastSeen.Format "2006-01-02"}}</td>
<td class="hint">{{ts .LastNotAfter}}</td>
{{end}}</tr>`))

// footTpl interpolates query/cursor values raw: html/template applies
// exactly one contextual URL escaping in query-parameter position.
// Pre-encoding here (the old urlquery func) double-encoded every
// operator query - %3A became %253A and pagination broke for any
// query containing colons, spaces or other special characters.
var footTpl = template.Must(template.New("foot").Parse(`<p>{{.Kind}}: {{.Count}} row(s){{if .HaveNext}}{{if .Names}} (display cap - more exist){{else}}+ (page limit){{end}}{{end}} in {{.Elapsed}} &middot; page {{.Page}}
{{if .Wc}}<br>wildcard fallback: no exact matches - rows show coverage by <b>{{.Wc}}</b> (stored-name match, not proof of validity){{end}}
{{if .PrevOK}}&nbsp; <a href="#" onclick="return goPrev()">&larr; prev</a>{{end}}
{{if and .HaveNext (not .Names)}}&nbsp; <a href="search?q={{.Query}}{{if .NextAfter}}&amp;after={{.NextAfter}}{{end}}{{if .NextDom}}&amp;afterd={{.NextDom}}{{end}}&amp;page={{.NextPage}}{{if .Dedup}}&amp;dedup={{.Dedup}}{{end}}{{if .Noexp}}&amp;noexp=1{{end}}{{if .Wc}}&amp;wc={{.Wc}}{{end}}">next page &rarr;</a>{{end}}</p>`))

// qhref builds a search href query value for a pivot link: prefix is the
// query operator (or empty for a plain domain), val the term. Values with
// whitespace are quoted so splitTerms keeps them as one term; embedded
// quotes are stripped defensively since the grammar has no escape for them.
// The result is interpolated into html/template URL attributes, which
// escape it exactly once contextually - it must NOT be pre-encoded here.
// fphex strips the colons of the stored fingerprint form for use in URL paths.
func fphex(fp string) string { return strings.ReplaceAll(fp, ":", "") }

// fpColonForm normalizes a hex fingerprint (40 or 64 chars, colons or not)
// to the stored uppercase colon-separated form; "" if the input is malformed.
func fpColonForm(fp string) string {
	h := strings.ToUpper(strings.ReplaceAll(fp, ":", ""))
	if len(h) != 64 && len(h) != 40 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

func qhref(prefix, val string) string {
	v := val
	if strings.ContainsAny(v, " \t") {
		v = `"` + strings.ReplaceAll(v, `"`, "") + `"`
	}
	return prefix + v
}

var certTpl = template.Must(template.New("cert").Funcs(
	template.FuncMap{"ts": tsFormat, "qhref": qhref, "fphex": fphex}).Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>cert {{.Index}}</title>
<style>
body{font-family:monospace;font-size:13px;margin:2em auto;padding:0 12px;max-width:1200px;box-sizing:border-box}
.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #999;padding:3px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#ddd;width:220px}
pre{white-space:pre-wrap;word-break:break-all;margin:0}
.spin{display:inline-block;width:12px;height:12px;border:2px solid #999;
border-top-color:#222;border-radius:50%;animation:sp .8s linear infinite;
vertical-align:-2px;margin-right:.4em}
@keyframes sp{to{transform:rotate(360deg)}}
</style><base href="{{.Base}}"></head><body>
<p><a href="">&larr; search</a></p>
{{if .Err}}<p>{{.Err}}</p>{{else}}{{if .Candidates}}
<h3>ambiguous cert_index {{.Index}}</h3>
<p>cert_index is the per-log entry number, not a global id - this index is
shared by {{len .Candidates}} different certificates from different logs.
Pick the intended one; fingerprinted links are unambiguous:</p>
<table>
<tr><th>fingerprint</th><th>subject CN</th><th>names</th></tr>
{{range .Candidates}}<tr><td><a href="cert/{{$.Index}}/{{fphex .Fp}}">{{.Fp}}</a></td><td>{{.CN}}</td><td>{{.Domains}}</td></tr>
{{end}}</table>
{{else}}
<div class="tw"><table>
<tr><th>cert_index</th><td>{{.Index}}</td></tr>
<tr><th>seen (inserted)</th><td>{{.Seen}}</td></tr>
<tr><th>not_before</th><td>{{ts .NotBefore}}</td></tr>
<tr><th>not_after</th><td>{{ts .NotAfter}}</td></tr>
<tr><th>subject CN</th><td>{{if .CN}}<a href="search?q={{qhref "cn:" .CN}}">{{.CN}}</a>{{end}}</td></tr>
<tr><th>subject O / L / ST / C / OU</th><td>{{if .O}}<a href="search?q={{qhref "o:" .O}}">{{.O}}</a>{{end}} / {{if .L}}<a href="search?q={{qhref "l:" .L}}">{{.L}}</a>{{end}} / {{if .ST}}<a href="search?q={{qhref "st:" .ST}}">{{.ST}}</a>{{end}} / {{if .C}}<a href="search?q={{qhref "c:" .C}}">{{.C}}</a>{{end}} / {{if .OU}}<a href="search?q={{qhref "ou:" .OU}}">{{.OU}}</a>{{end}}</td></tr>
<tr><th>email_address</th><td>{{.Email}}</td></tr>
{{if .Names}}<tr><th>names (hostnames)</th><td>{{range .Names}}<a href="search?q={{qhref "" .}}">{{.}}</a> {{end}}</td></tr>{{else}}<tr><th>names (hostnames)</th><td><pre>{{.NamesPretty}}</pre></td></tr>{{end}}
<tr><th>subject_alt_name (raw)</th><td><pre>{{.SAN}}</pre></td></tr>
<tr><th>serial_number</th><td>{{if .Serial}}<a href="search?q={{qhref "serial:" .Serial}}">{{.Serial}}</a>{{end}}</td></tr>
<tr><th>fingerprint (sha256)</th><td>{{.Fingerprint}}</td></tr>
<tr><th>signature_algorithm</th><td>{{.SigAlg}}</td></tr>
<tr><th>authority_key_identifier</th><td>{{if .AKI}}<a href="search?q={{qhref "aki:" .AKI}}">{{.AKI}}</a> <span class="hint">(certs from this CA key)</span>{{end}}</td></tr>
<tr><th>subject_key_identifier</th><td>{{if .SKI}}<a href="search?q={{qhref "ski:" .SKI}}">{{.SKI}}</a> <span class="hint">(reissues on this key)</span>{{end}}</td></tr>
<tr><th>authority_info_access</th><td><pre>{{.AIA}}</pre></td></tr>
<tr><th>key_usage</th><td>{{.KU}}</td></tr>
<tr><th>extended_key_usage</th><td>{{.EKU}}</td></tr>
<tr><th>basic_constraints</th><td>{{.BC}}</td></tr>
<tr><th>certificate_policies</th><td>{{.CP}}</td></tr>
<tr><th>scts</th><td><pre>{{.SCT}}</pre></td></tr>
<tr><th>tld / root_domain</th><td>{{.TLD}} / {{if .RootDomain}}<a href="search?q={{qhref "" .RootDomain}}">{{.RootDomain}}</a>{{end}}</td></tr>
<tr><th>cert_link</th><td><a href="{{.CertLink}}">{{.CertLink}}</a></td></tr>
<tr><th>issuer</th><td>{{if .Issuer}}<a href="search?q={{qhref "issuer:" .Issuer}}">{{.Issuer}}</a>{{else}}<span class="hint">not recorded (pre-column row)</span>{{end}}</td></tr>
</table></div>
{{end}}
<div id="enrich"><p class="hint"><span class="spin"></span>fetching full certificate from the log&hellip;</p></div>
<script>
(function(){
var u=new URL(location),m=u.pathname.match(/\/cert\/(\d+)(?:\/([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}))?/);
if(!m)return;
fetch('certentry?idx='+m[1]+(m[2]?'&fp='+m[2]:'')).then(function(r){return r.json()}).then(function(d){
var e=document.getElementById('enrich');
if(d.error){e.innerHTML='<p class="hint">log enrichment unavailable: '+esc(d.error)+'</p>';return}
function tbl(rows){var t='<div class="tw"><table>';rows.forEach(function(r){
t+='<tr><th>'+esc(r.k)+'</th><td>'+esc(r.v)+'</td></tr>'});return t+'</table></div>'}
var h='<h4>from log entry'+(d.precert?' (precertificate)':'')+'</h4>';
if(d.leaf)h+=tbl(d.leaf);
if(d.chain&&d.chain.length){
h+='<h4>chain ('+d.chain_length+' certificate'+(d.chain_length==1?'':'s')+')</h4>';
d.chain.forEach(function(c,i){h+='<p class="hint">chain certificate '+(i+2)+'</p>'+tbl(c)})}
e.innerHTML=h;
}).catch(function(){var e=document.getElementById('enrich');if(e)e.innerHTML=''});
function esc(s){var d=document.createElement('div');d.textContent=s;return d.innerHTML}
})();
</script>
{{end}}
</body></html>`))

func tsFormat(v uint64) string {
	if v == 0 {
		return ""
	}
	// not_before/not_after are unix seconds (may be ms on some feeds - detect)
	if v > 1e12 {
		v /= 1000
	}
	return time.Unix(int64(v), 0).UTC().Format("2006-01-02 15:04:05")
}

// sseWriter frames output as server-sent events. Cloudflare and other
// buffering proxies pass text/event-stream through live, unlike HTML
// bodies which they hold until the response completes.
type sseWriter struct {
	w  io.Writer
	fl http.Flusher
	mu sync.Mutex
}

// send emits one event; multi-line data is split into separate data:
// lines per the SSE spec.
func (s *sseWriter) send(event, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if event != "" {
		fmt.Fprintf(s.w, "event: %s\n", event)
	}
	for _, l := range strings.Split(data, "\n") {
		fmt.Fprintf(s.w, "data: %s\n", l)
	}
	io.WriteString(s.w, "\n")
	if s.fl != nil {
		s.fl.Flush()
	}
}

// beat emits a comment heartbeat so idle phases (long scans producing
// no rows) do not trip proxy idle timeouts (~100s on Cloudflare).
func (s *sseWriter) beat() {
	s.mu.Lock()
	defer s.mu.Unlock()
	io.WriteString(s.w, ": hb\n\n")
	if s.fl != nil {
		s.fl.Flush()
	}
}

// tplStr renders a template into a string for SSE payloads.
func tplStr(t *template.Template, data any) string {
	var sb strings.Builder
	t.Execute(&sb, data)
	return sb.String()
}

func searchHandler(w http.ResponseWriter, r *http.Request) {
	acc := r.Header.Get("Accept")
	switch {
	case r.URL.Query().Get("output") == "json" || strings.Contains(acc, "application/json") || strings.Contains(acc, "x-ndjson"):
		searchJSON(w, r)
	case strings.Contains(acc, "text/event-stream"):
		searchSSE(w, r)
	case strings.Contains(acc, "text/html"):
		searchShell(w, r)
	default:
		searchInline(w, r) // curl/API clients: inline rows as before
	}
}

// scanSem bounds concurrent ClickHouse scans - one unbounded query can
// saturate the box (the cas incident), so excess searches queue instead
// of piling onto it.
var scanSem = make(chan struct{}, 4)

// runSearch executes the parsed query and calls emitRow per display
// row; emitStatus (may be nil) reports phase progress for streamed UIs.
// Returns the error text, row count, and pagination cursor.
// dedupMode: "1"/"true"/"on" folds names: to eTLD+1 and collapses
// precert/leaf pairs in row searches, "dom" folds only names:,
// "pre" collapses only precert/leaf pairs.
// hostsAggReady reports whether the dom_stats backfill completed and was
// validated (persisted marker, not mere table existence). Cached 60s -
// publishing readiness is a one-way operational event. Any error
// (missing table, permissions) means the live path is used.
var aggReadyCache = struct {
	sync.Mutex
	at time.Time
	ok bool
}{}

func hostsAggReady(qctx context.Context) bool {
	aggReadyCache.Lock()
	defer aggReadyCache.Unlock()
	if time.Since(aggReadyCache.at) < time.Minute {
		return aggReadyCache.ok
	}
	var n uint64
	err := chConn.QueryRow(qctx,
		`SELECT count() FROM `+flagDBOr()+`.dom_stats_meta WHERE k = 'backfill_complete' AND v = '1'`).Scan(&n)
	aggReadyCache.at = time.Now()
	aggReadyCache.ok = err == nil && n > 0
	return aggReadyCache.ok
}

func runSearch(qctx context.Context, pq parsed, after uint64, afterd string, wcParent string, dedupMode string, noexp bool,
	emitRow func(row), emitName func(nameRow), emitStatus func(string), emitNotice func(string)) (qErr string, count int, haveNext bool, lastIdx uint64, lastDom string, wcMatch string) {

	domFold := dedupMode != "" && dedupMode != "pre"
	preFold := dedupMode != "" && dedupMode != "dom"

	select {
	case scanSem <- struct{}{}:
	default:
		// at capacity - queue rather than add another scan. A second
		// blocked select releases us on a slot or on ctx cancel.
		if emitStatus != nil {
			emitStatus("queued - scan slots busy")
		}
		select {
		case scanSem <- struct{}{}:
		case <-qctx.Done():
			qErr = "query cancelled while queued"
			return
		}
	}
	defer func() { <-scanSem }()

	var wcCand string
	if wcParent != "" {
		// continuation of a wildcard-fallback result stream: the bare-name
		// primary is empty by construction, so pages beyond the first query
		// the covering wildcard directly. wcParent only ever comes from a
		// validated fallback link.
		wcMatch = wcParent
	} else if pq.bareName != "" && after == 0 && afterd == "" {
		// first page of an unqualified bare-hostname query - the fallback
		// fires only when the primary result is successful and fully empty.
		wcCand = wildcardParent(pq.bareName)
	}
	terms := hlTerms(pq)
	if noexp {
		// hide already-expired certs - appended to every predicate shape:
		// the plain/names where, and the phase-2 SAN re-check when set.
		// Phase-1 index seeks can't filter it (certs_idx/certs_dom have no
		// not_after column) and just return slightly stale index sets that
		// phase 2 then prunes.
		now := uint64(time.Now().Unix())
		pq.where += " AND not_after >= ?"
		pq.args = append(pq.args, now)
		if pq.p2where != "" {
			pq.p2where += " AND not_after >= ?"
			pq.p2args = append(pq.p2args, now)
		}
	}
	var lastSt time.Time
	status := func(s string) {
		// throttle to one update per 2s - scans emit no rows, so these
		// are the only signs of life during a long phase-1
		if emitStatus != nil && time.Since(lastSt) > 2*time.Second {
			emitStatus(s)
			lastSt = time.Now()
		}
	}

	if pq.hosts {
		if pq.hostDom == "" {
			// unreachable through hostsQuery (errors arrive with hosts=false)
			// but an empty scope here degenerates to endsWith(domain, '.')
			qErr = "hosts: invalid scope - plain domain or %.domain form only"
			return
		}
		// hosts: inventory - dom_stats when the backfill readiness marker
		// exists, live GROUP BY over certs otherwise. Both paths share the
		// same scope, ordering (domain_rev), page boundaries and output shape.
		if dedupMode != "" || noexp {
			qErr = "hosts: does not support dedup/noexp - the precomputed aggregate cannot honor them, and silently diverging from the live path is worse than a clear rejection"
			return
		}
		rev := revStr(pq.hostDom)
		var where string
		var args []any
		useAgg := hostsAggReady(qctx)
		if useAgg {
			status("scanning dom_stats aggregate")
			if pq.hostSubsOnly {
				where = `startsWith(domain_rev, ?)`
				args = []any{rev + "."}
			} else {
				where = `(domain_rev = ? OR startsWith(domain_rev, ?))`
				args = []any{rev, rev + "."}
			}
			if afterd != "" {
				where += ` AND domain_rev > ?`
				args = append(args, revStr(afterd))
			}
		} else {
			status("aggregating live over certs (pre-backfill path)")
			// root_domain prefilter via eTLD+1 of the scope: every name equal to
			// or under the scope shares that registrable domain. Public-suffix
			// scopes (co.uk, github.io) have no eTLD+1 - no prefilter, full scan.
			dom, dotdom := pq.hostDom, "."+pq.hostDom
			dompred, domargs := `(domain = ? OR endsWith(domain, ?))`, []any{dom, dotdom}
			if pq.hostSubsOnly {
				dompred, domargs = `endsWith(domain, ?)`, []any{dotdom}
			}
			if e1, err := publicsuffix.EffectiveTLDPlusOne(pq.hostDom); err == nil {
				where = `root_domain = ? AND ` + dompred
				args = append([]any{e1}, domargs...)
			} else {
				where = dompred
				args = domargs
			}
			if afterd != "" {
				where += ` AND reverse(domain) > ?`
				args = append(args, revStr(afterd))
			}
		}
		var q string
		if useAgg {
			q = "SELECT domain, uniqCombined64Merge(certs) AS c, minMerge(first_seen) AS fs, " +
				"maxMerge(last_seen) AS ls, maxMerge(last_not_after) AS lna, maxMerge(mi) AS mi " +
				"FROM " + flagDBOr() + ".dom_stats WHERE " + where + " " +
				"GROUP BY domain_rev, domain ORDER BY domain_rev LIMIT ?"
		} else {
			q = "SELECT domain, uniqCombined64(cert_index) AS c, min(timestamp) AS fs, " +
				"max(timestamp) AS ls, max(not_after) AS lna, max(cert_index) AS mi " +
				"FROM " + flagDBOr() + "." + flagTableOr() + " WHERE " + where + " " +
				"GROUP BY domain ORDER BY reverse(domain) LIMIT ?"
		}
		args = append(args, *flagLimit+1)
		nr, err := chConn.Query(qctx, q, args...)
		if err != nil {
			qErr = err.Error()
			return
		}
		defer nr.Close()
		var rows []nameRow
		for nr.Next() {
			var v nameRow
			if err := nr.Scan(&v.Domain, &v.Count, &v.FirstSeen, &v.LastSeen, &v.LastNotAfter, &v.Index); err != nil {
				qErr = "scan: " + err.Error()
				return
			}
			v.Hosts = true
			v.Hl = terms
			rows = append(rows, v)
		}
		if err := nr.Err(); err != nil {
			qErr = err.Error()
			return
		}
		if len(rows) > *flagLimit {
			haveNext = true
			rows = rows[:*flagLimit]
		}
		for _, v := range rows {
			lastDom = v.Domain
			emitName(v)
			count++
		}
		return
	}

	if pq.names {
		// distinct-name aggregation on certs - domain is its leading PK,
		// so exact/prefix filters seek and GROUP BY domain aggregates in
		// order (rows stream out progressively). No LIMIT: GROUP BY
		// materializes the full match set regardless, so paging saved no
		// server work - return everything and let it stream. afterd is
		// still honoured as a manual domain > cursor for old links.
		nwhere := "(" + pq.where + ")"
		nargs := append([]any{}, pq.args...)
		groupCol, cursorCol := "domain", "domain"
		if domFold {
			// fold every name to its eTLD+1: root_domain is already the
			// registrable domain per row, so GROUP BY root_domain is the
			// same dedup - just done in ClickHouse instead of Go.
			groupCol, cursorCol = "root_domain", "root_domain"
			nwhere += ` AND root_domain != ''`
		}
		if afterd != "" {
			nwhere += " AND " + cursorCol + " > ?"
			nargs = append(nargs, afterd)
		}
		status("aggregating distinct names")
		exCol := ""
		if domFold {
			// one example of the folded names - without it a match like
			// names:*bla* would show only bla.com and hide which
			// subdomain actually matched. argMax picks a name from the
			// newest cert in the group, consistent with mi.
			exCol = `, argMax(domain, cert_index) AS ex`
		}
		nr, err := chConn.Query(qctx,
			`SELECT `+groupCol+` AS domain, max(cert_index) AS mi, count() AS c, min(timestamp) AS first_seen`+exCol+`, argMax(fingerprint, cert_index) AS fp
			 FROM `+flagDBOr()+`.`+flagTableOr()+`
			 WHERE `+nwhere+`
			 GROUP BY `+groupCol+`
			 ORDER BY `+groupCol+` ASC`, nargs...)
		if err != nil {
			qErr = err.Error()
			return
		}
		defer nr.Close()
		const namesCap = 50000 // display cap - unbounded tables kill browsers
		for nr.Next() {
			if count >= namesCap {
				haveNext = true // truncated - 'more exist' signal for foot/JSON
				break
			}
			var v nameRow
			var err error
			if domFold {
				err = nr.Scan(&v.Domain, &v.Index, &v.Count, &v.FirstSeen, &v.Example, &v.Fingerprint)
			} else {
				err = nr.Scan(&v.Domain, &v.Index, &v.Count, &v.FirstSeen, &v.Fingerprint)
			}
			if err != nil {
				qErr = "scan: " + err.Error()
				return
			}
			if v.Example == v.Domain {
				v.Example = "" // apex matched - nothing hidden to show
			}
			v.Hl = terms
			lastDom = v.Domain
			emitName(v)
			count++
		}
		if err := nr.Err(); err != nil {
			qErr = err.Error()
		}
		return
	}

	where := "(" + pq.where + ")"
	args := append([]any{}, pq.args...)
	if after > 0 {
		if pq.single && afterd != "" {
			// row-level cursor: rows share cert_index across SANs, so a
			// cert_index-only cursor would drop siblings at the boundary
			where += " AND (cert_index, domain) > (?, ?)"
			args = append(args, after, afterd)
		} else {
			where += " AND cert_index > ?"
			args = append(args, after)
		}
	}
	args = append(args, *flagLimit+1)

	const cols = `cert_index, timestamp, not_before, not_after, cn, domain, serial_number, o, hostnames, issuer, authority_key_identifier, fingerprint`
	// dedup=pre (and dedup=1) collapses precert/leaf pairs: they share
	// serial + signing key, so the first row per (serial, aki) wins.
	// Best-effort across pages - siblings can straddle a page boundary.
	var seenPair map[string]bool
	if preFold {
		seenPair = map[string]bool{}
	}
	emit := func(rows driver.Rows, capRows bool) {
		defer rows.Close()
		for rows.Next() {
			var rw row
			if err := rows.Scan(&rw.Index, &rw.Seen, &rw.NotBefore, &rw.NotAfter,
				&rw.CN, &rw.Domain, &rw.Serial, &rw.O, &rw.Hostnames, &rw.Issuer, &rw.AKI, &rw.Fingerprint); err != nil {
				qErr = "scan: " + err.Error()
				return
			}
			if capRows && count == *flagLimit {
				haveNext = true // extra row only signals the next page
				continue
			}
			if seenPair != nil {
				k := rw.Serial + "|" + rw.AKI
				if seenPair[k] {
					continue
				}
				seenPair[k] = true
			}
			// phase-2 emits rows unsorted - the cursor must track the max
			// index seen (with its last-seen domain for the row-level
			// tiebreak), not whatever row happened to arrive last
			if rw.Index >= lastIdx {
				lastIdx, lastDom = rw.Index, rw.Domain
			}
			// decode once for JSON emitters; HTML emitters use the
			// joined form below. Unbounded (names:) never reaches here.
			json.Unmarshal([]byte(rw.Hostnames), &rw.Names)
			rw.Hostnames = shortNames(rw.Hostnames, 200)
			rw.Hl = terms
			emitRow(rw)
			count++
		}
		if qErr == "" {
			if err := rows.Err(); err != nil {
				qErr = err.Error()
			}
		}
	}

	if pq.single {
		// bounded match set - ORDER BY+LIMIT keeps a small heap server-side,
		// and one scan beats find-indexes-then-refetch on the same granules
		status("single scan running")
		rows, err := chConn.Query(qctx,
			`SELECT `+cols+` FROM `+flagDBOr()+`.`+flagTableOr()+`
			 WHERE `+where+` ORDER BY cert_index, domain LIMIT ?`, args...)
		if err != nil {
			qErr = err.Error()
		} else {
			emit(rows, true)
		}
	} else {
		// Phase 1: pick matching cert_index values (sorts only UInt64s - the
		// ORDER BY over giant hostnames strings blows server memory otherwise)
		p1table := flagDBOr() + "." + flagTableOr()
		p1where, p1args := where, args
		switch {
		case pq.domwhere != "" && flagDomOr() != "":
			// domain-scope predicates seek on certs_dom: the domain_rev
			// ordering turns suffix scopes into bounded prefix ranges
			p1table = flagDomOr()
			p1where = "(" + pq.domwhere + ")"
			p1args = append([]any{}, pq.domargs...)
			if after > 0 {
				p1where += " AND cert_index > ?"
				p1args = append(p1args, after)
			}
			p1args = append(p1args, *flagLimit+1)
		case pq.p1where != "" && flagIdxOr() != "":
			// domain-only predicates scan the narrow certs_idx instead - its
			// (cert_index, domain) sort order also lets ORDER BY cert_index
			// early-terminate at the LIMIT
			p1table = flagIdxOr()
			p1where = "(" + pq.p1where + ")"
			p1args = append([]any{}, pq.p1args...)
			if after > 0 {
				p1where += " AND cert_index > ?"
				p1args = append(p1args, after)
			}
			p1args = append(p1args, *flagLimit+1)
		}
		status("phase 1: finding matching cert_index values")
		// DISTINCT is load-bearing: cert_index repeats per SAN row in
		// certs_idx/certs_dom, so a bare LIMIT would window rows, not
		// distinct indexes - collapsing to few indexes per page and
		// suppressing haveNext while more matches exist.
		idxRows, err := chConn.Query(qctx,
			`SELECT DISTINCT cert_index FROM `+p1table+`
			 WHERE `+p1where+`
			 ORDER BY cert_index ASC
			 LIMIT ?`, p1args...)
		var indexes []uint64
		if err != nil {
			qErr = err.Error()
		} else {
			for idxRows.Next() {
				var ix uint64
				if err := idxRows.Scan(&ix); err != nil {
					qErr = "scan: " + err.Error()
					break
				}
				if len(indexes) == 0 || indexes[len(indexes)-1] != ix {
					indexes = append(indexes, ix)
				}
			}
			if qErr == "" {
				if err := idxRows.Err(); err != nil {
					qErr = err.Error()
				}
			}
			idxRows.Close()
		}
		if qErr == "" && len(indexes) > *flagLimit {
			haveNext = true
			indexes = indexes[:*flagLimit]
		}
		if len(indexes) > 0 {
			lastIdx = indexes[len(indexes)-1]
		}

		// Phase 2: fetch the display columns for just those indices. Route
		// through certs_idx when configured: the (cert_index, domain) lookup
		// turns this into domain-PK seeks instead of a wide-table bloom
		// rescan on cert_index.
		if qErr == "" {
			if emitStatus != nil {
				emitStatus(fmt.Sprintf(
					"phase 2: fetching %d certificate(s)", len(indexes)))
			}
		}
		if qErr == "" && len(indexes) > 0 {
			// inline the uint64 list - parameter binds are not 'constant' for IN
			var sb strings.Builder
			for i, v := range indexes {
				if i > 0 {
					sb.WriteByte(',')
				}
				sb.WriteString(strconv.FormatUint(v, 10))
			}
			pred := `cert_index IN (` + sb.String() + `)`
			if idxTbl := flagIdxOr(); idxTbl != "" {
				pred = `domain IN (SELECT domain FROM ` + idxTbl +
					` WHERE cert_index IN (` + sb.String() + `)) AND ` + pred
			}
			// re-apply the user's predicate: each row is one SAN, and a cert
			// covering both the searched name and unrelated SANs would else
			// show those siblings too. Domain-scope queries substitute the
			// SAN-exact p2where here - a bare subdomain has no root_domain
			// value and would match nothing otherwise. No ORDER BY - sorting
			// would make CH buffer every row before emitting the first;
			// granule order is fine and lets rows stream out as they are read.
			p2, p2a := where, args[:len(args)-1]
			if pq.p2where != "" {
				p2 = "(" + pq.p2where + ")"
				p2a = append([]any{}, pq.p2args...)
				if after > 0 {
					p2 += " AND cert_index > ?"
					p2a = append(p2a, after)
				}
			}
			pred = p2 + ` AND ` + pred
			rows, err := chConn.Query(qctx,
				`SELECT `+cols+` FROM `+flagDBOr()+`.`+flagTableOr()+`
				 WHERE `+pred, p2a...)
			if err != nil {
				qErr = err.Error()
			} else {
				// all rows of the selected indexes belong to this page -
				// the index count already limited it
				emit(rows, false)
				lastDom = "" // phase-2 rows are unordered; the cursor is cert_index-only here
			}
		}
	}
	var wcRun string
	if qErr == "" && wcMatch == "" && count == 0 && wcCand != "" {
		// primary empty on a valid bare-hostname first page: try the exact
		// one-level wildcard parent. This is a stored-name fallback - no
		// statement about certificate validity, trust or hostname verification.
		wcRun = wcCand
	} else if qErr == "" && wcMatch != "" {
		wcRun = wcMatch // continuation page - annotation already established
	}
	if qErr == "" && wcRun != "" {
		wcWhere := `domain = ?`
		wcArgs := []any{wcRun}
		if noexp {
			wcWhere += ` AND not_after >= ?`
			wcArgs = append(wcArgs, uint64(time.Now().Unix()))
		}
		// cursor continuation for fallback pages: rows share the row-level
		// (cert_index, domain) ordering used by the primary paths.
		if after > 0 {
			if afterd != "" {
				wcWhere += ` AND (cert_index, domain) > (?, ?)`
				wcArgs = append(wcArgs, after, afterd)
			} else {
				wcWhere += ` AND cert_index > ?`
				wcArgs = append(wcArgs, after)
			}
		}
		wcArgs = append(wcArgs, *flagLimit+1)
		const cols = `cert_index, timestamp, not_before, not_after, cn, domain, serial_number, o, hostnames, issuer, authority_key_identifier, fingerprint`
		rows, err := chConn.Query(qctx,
			`SELECT `+cols+` FROM `+flagDBOr()+`.`+flagTableOr()+
				` WHERE `+wcWhere+` ORDER BY cert_index, domain LIMIT ?`, wcArgs...)
		if err != nil {
			qErr = err.Error()
		} else {
			var wrows []row
			for rows.Next() {
				var rw row
				if err := rows.Scan(&rw.Index, &rw.Seen, &rw.NotBefore, &rw.NotAfter,
					&rw.CN, &rw.Domain, &rw.Serial, &rw.O, &rw.Hostnames, &rw.Issuer, &rw.AKI, &rw.Fingerprint); err != nil {
					qErr = "scan: " + err.Error()
					break
				}
				wrows = append(wrows, rw)
			}
			rows.Close()
			if qErr == "" {
				if len(wrows) > *flagLimit {
					haveNext = true
					wrows = wrows[:*flagLimit]
				}
				if len(wrows) > 0 {
					wcMatch = wcRun
					if emitNotice != nil {
						emitNotice("no exact matches - showing coverage by wildcard " + wcMatch)
					}
				}
				seenPair := map[string]bool{}
				preFold := dedupMode != "" && dedupMode != "dom"
				terms := hlTerms(pq)
				for _, rw := range wrows {
					if preFold {
						k := rw.Serial + "|" + rw.AKI
						if seenPair[k] {
							continue
						}
						seenPair[k] = true
					}
					if rw.Index >= lastIdx {
						lastIdx, lastDom = rw.Index, rw.Domain
					}
					json.Unmarshal([]byte(rw.Hostnames), &rw.Names)
					rw.Hostnames = shortNames(rw.Hostnames, 200)
					rw.Hl = terms
					emitRow(rw)
					count++
				}
			}
		}
	}
	if qErr != "" && qctx.Err() == context.DeadlineExceeded {
		qErr = fmt.Sprintf("query exceeded the %s server-side budget - too broad or too much load; try a narrower name", flagQTimeout)
	}
	return
}

// searchArgs pulls the query params shared by all response modes.
func searchArgs(r *http.Request) (q string, after uint64, afterd string, wc string, page int, pq parsed, dedupMode string, noexp bool) {
	q = r.URL.Query().Get("q")
	after, _ = strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	afterd = r.URL.Query().Get("afterd")
	page, _ = strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	pq = parseQuery(q)
	switch r.URL.Query().Get("dedup") {
	case "1", "true", "on", "pre", "dom":
		dedupMode = r.URL.Query().Get("dedup")
	}
	// crt.sh-style exclude=expired, plus a short form for the UI checkbox
	if r.URL.Query().Get("exclude") == "expired" {
		noexp = true
	}
	switch r.URL.Query().Get("noexp") {
	case "1", "true", "on":
		noexp = true
	}
	return
}

type footData struct {
	Kind      string
	Count     int
	HaveNext  bool
	NextAfter uint64
	NextDom   string
	Elapsed   string
	Query     string
	Page      int
	PrevOK    bool
	NextPage  int
	Dedup     string
	Noexp     bool
	Names     bool
	Hosts     bool
	Wc        string
}

// searchShell serves the instant-loading page for browsers: markup and
// the loading widget only. A small script then opens an EventSource on
// the same URL (Accept: text/event-stream) and rows stream in live -
// this survives response-buffering proxies such as Cloudflare, which
// would otherwise hold the whole page until the query finishes.
func searchShell(w http.ResponseWriter, r *http.Request) {
	q, _, _, _, _, pq, dedup, noexp := searchArgs(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Query: q, Base: base, Dedup: dedup, Noexp: noexp, Watch: r.URL.Query().Get("watch") == "1"})
	if q == "" {
		io.WriteString(w, "</body></html>")
		return
	}
	fmt.Fprintf(w, "<p>%s:</p>\n", template.HTMLEscapeString(pq.kind))
	header := `<tr><th>cert_index</th><th>seen</th><th>not_before</th><th>not_after</th>` +
		"<th>cn</th><th>names</th><th>serial</th><th>subject O</th><th>issuer</th></tr>"
	if pq.names {
		header = `<tr><th>name</th><th>latest cert_index</th><th>rows</th><th>first seen</th></tr>`
	}
	if pq.hosts {
		header = `<tr><th>name</th><th>latest cert_index</th><th>certs</th><th>first seen</th><th>last seen</th><th>last expiry</th></tr>`
	}
	io.WriteString(w, `<div id="ld"><span class="spin"></span>`+
		`querying clickhouse&hellip; <span id="elt">0.0</span>s`+
		` &mdash; <span id="st">starting</span></div>`+"\n"+
		`<div class="tw" id="tw"><table>`+"\n"+header+"\n<tbody id=\"rt\"></tbody></table></div>\n"+
		`<script>var _t0=Date.now(),_tm=setInterval(function(){`+
		`var e=document.getElementById('elt');`+
		`if(!e){clearInterval(_tm);return}`+
		`e.textContent=((Date.now()-_t0)/1000).toFixed(1)},100);`+
		`var es=new EventSource(location.href),tb=document.getElementById('rt'),`+
		`tw=document.getElementById('tw');`+
		`function fin(){clearInterval(_tm);var l=document.getElementById('ld');`+
		`if(l)l.remove();es.close();}`+
		`es.addEventListener('row',function(e){tb.insertAdjacentHTML('beforeend',e.data)});`+
		`es.addEventListener('status',function(e){`+
		`var s=document.getElementById('st');if(s)s.textContent=e.data});`+
		`es.addEventListener('end',function(e){`+
		`tw.insertAdjacentHTML('afterend',e.data);fin()});`+
		`es.addEventListener('err',function(e){`+
		`tw.insertAdjacentHTML('afterend','<p class="err">'+`+
		`e.data.replace(/&/g,'&amp;').replace(/</g,'&lt;')+'</p>');fin()});`+
		`es.onerror=function(){`+
		`tw.insertAdjacentHTML('afterend','<p class="err">connection lost - the query may have died server-side; retry</p>');`+
		`fin()};</script>`+"\n</body></html>")
}

// searchSSE runs the query and streams one `row` event per result row
// plus a final `end` (footer html) or `err` event. Heartbeat comments
// keep the connection alive through proxies during long scans.
func searchSSE(w http.ResponseWriter, r *http.Request) {
	q, after, afterd, wc, page, pq, dedup, noexp := searchArgs(r)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	fl, _ := w.(http.Flusher)
	sse := &sseWriter{w: w, fl: fl}

	qctx, qcancel := context.WithTimeout(r.Context(), *flagQTimeout)
	defer qcancel()

	hb := time.NewTicker(15 * time.Second)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-hb.C:
				sse.beat()
			}
		}
	}()
	defer hb.Stop()

	start := time.Now()
	watch := r.URL.Query().Get("watch") == "1" && !pq.names && !pq.hosts
	watchBounded := pq.domwhere != "" || pq.p1where != "" || pq.single
	if watch && !watchBounded {
		// an unscoped watch would wide-scan the full table every cycle even
		// with index paths - the timestamp window alone is no seek. Domain-scoped
		// watches are bloom-bounded.
		sse.send("status", "watch unavailable for unscoped queries (full-scan cost) - use a domain-scoped query")
		watch = false
	}
	var lastSeen time.Time
	var maxIdx uint64
	onRow := func(rw row) {
		if rw.Seen.After(lastSeen) {
			lastSeen = rw.Seen
		}
		if rw.Index > maxIdx {
			maxIdx = rw.Index
		}
		sse.send("row", tplStr(rowTpl, rw))
	}
	// both phases emit through this dedup wrapper: the initial rows seed the
	// keyset, otherwise the first poll's 2s overlap window would re-emit them.
	// the key carries the fingerprint because cert_index collides across logs
	seenKeys := map[string]bool{}
	emitRow := func(rw row) {
		k := fmt.Sprint(rw.Index, "|", rw.Domain, "|", rw.Fingerprint)
		if seenKeys[k] {
			return
		}
		if len(seenKeys) > 2000 {
			seenKeys = map[string]bool{}
		}
		seenKeys[k] = true
		onRow(rw)
	}
	qErr, count, haveNext, lastIdx, lastDom, wcMatch := runSearch(qctx, pq, after, afterd, wc, dedup, noexp,
		emitRow,
		func(nr nameRow) { sse.send("row", tplStr(nameRowTpl, nr)) },
		func(s string) { sse.send("status", s) },
		func(n string) {
			sse.send("row", `<tr><td colspan="9" class="wcnote">`+template.HTMLEscapeString(n)+`</td></tr>`)
		})
	if qErr != "" {
		sse.send("err", qErr)
		return
	}
	if !watch {
		sse.send("end", tplStr(footTpl, footData{
			pq.kind, count, haveNext, lastIdx, lastDom,
			time.Since(start).String(), q, page, page > 1, page + 1,
			dedup, noexp, pq.names, pq.hosts, wcMatch}))
		return
	}

	// watch mode: keep the stream open, poll for newly ingested matches.
	// timestamp is insertion time (writers omit it - defaults server-side),
	// so it is the correct incremental cursor; cert_index is not, since
	// ingestion order across logs is not cert_index order. Second-resolution
	// timestamps force >= comparison plus row-key dedup.
	sse.send("status", "watching for new matches")
	if lastSeen.IsZero() {
		// pin the watermark once at watch start: re-reading time.Now() every
		// iteration (while zero rows keep it zero) ratchets the window ahead
		// of anything ingest can ever produce, so initially-empty watches
		// could never fire. The -2s comparison buffer plus row-key dedup
		// absorb the overlap with the initial query.
		lastSeen = time.Now()
	}
	deadline := time.Now().Add(30 * time.Minute)
	errStreak := 0
	for {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
		}
		if time.Now().After(deadline) {
			sse.send("status", "watch timed out after 30m - reload to continue")
			return
		}
		wpq := pq
		wpq.args = append([]any{}, pq.args...)
		wpred := "timestamp >= ?"
		var targ any = lastSeen.Add(-2 * time.Second)
		if lastSeen.IsZero() {
			targ = time.Now() // nothing emitted yet - only fresh rows count
		}
		wpq.where = "(" + pq.where + ") AND " + wpred
		wpq.args = append(wpq.args, targ)
		if pq.p2where != "" {
			wpq.p2where = "(" + pq.p2where + ") AND " + wpred
			wpq.p2args = append(append([]any{}, pq.p2args...), targ)
		}
		// aux tables carry timestamps since the cutover schema fix - scope
		// the phase-1 index scans with the same window rather than bypassing
		// them: on large zones new certs sit beyond the DISTINCT window
		// forever unless the timestamp filter happens inside the index scan
		if pq.domwhere != "" {
			wpq.domwhere = "(" + pq.domwhere + ") AND " + wpred
			wpq.domargs = append(append([]any{}, pq.domargs...), targ)
		}
		if pq.p1where != "" {
			wpq.p1where = "(" + pq.p1where + ") AND " + wpred
			wpq.p1args = append(append([]any{}, pq.p1args...), targ)
		}
		pctx, pcancel := context.WithTimeout(r.Context(), 60*time.Second)
		pErr, pcnt, _, _, _, _ := runSearch(pctx, wpq, 0, "", "", dedup, noexp,
			emitRow,
			func(nr nameRow) {},
			nil, nil)
		pcancel()
		if pErr != "" && r.Context().Err() == nil {
			errStreak++
			if errStreak >= 6 {
				// 30s of continuous failure is structural, not transient -
				// better an honest dead stop than 360 silent rescans
				sse.send("status", "watch aborted after repeated poll errors: "+pErr)
				return
			}
			sse.send("status", "watch poll error: "+pErr)
		} else {
			errStreak = 0
		}
		_ = pcnt
	}
}

// searchInline streams the plain-HTML page as before - for curl and
// other non-browser clients that cannot consume SSE.
func searchInline(w http.ResponseWriter, r *http.Request) {
	q, after, afterd, wc, page, pq, dedup, noexp := searchArgs(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no") // let rows trickle through nginx
	headTpl.Execute(w, formData{Query: q, Base: base, Dedup: dedup, Noexp: noexp, Watch: r.URL.Query().Get("watch") == "1"})
	if q == "" {
		io.WriteString(w, "</body></html>")
		return
	}
	fl, _ := w.(http.Flusher)
	fmt.Fprintf(w, "<p>%s:</p>\n", template.HTMLEscapeString(pq.kind))
	header := `<tr><th>cert_index</th><th>seen</th><th>not_before</th><th>not_after</th>` +
		"<th>cn</th><th>names</th><th>serial</th><th>subject O</th><th>issuer</th></tr>"
	if pq.names {
		header = `<tr><th>name</th><th>latest cert_index</th><th>rows</th><th>first seen</th></tr>`
	}
	if pq.hosts {
		header = `<tr><th>name</th><th>latest cert_index</th><th>certs</th><th>first seen</th><th>last seen</th><th>last expiry</th></tr>`
	}
	io.WriteString(w, `<div class="tw"><table>`+"\n"+header+"\n")
	if fl != nil {
		fl.Flush() // show the table skeleton while the query scans
	}

	qctx, qcancel := context.WithTimeout(r.Context(), *flagQTimeout)
	defer qcancel()

	start := time.Now()
	var n int
	qErr, count, haveNext, lastIdx, lastDom, wcMatch := runSearch(qctx, pq, after, afterd, wc, dedup, noexp,
		func(rw row) {
			rowTpl.Execute(w, rw)
			if n++; fl != nil && n%16 == 0 {
				fl.Flush()
			}
		},
		func(nr nameRow) {
			nameRowTpl.Execute(w, nr)
			if n++; fl != nil && n%16 == 0 {
				fl.Flush()
			}
		}, nil,
		func(nt string) {
			fmt.Fprintf(w, `<tr><td colspan="9" class="wcnote">%s</td></tr>`, template.HTMLEscapeString(nt))
		})

	if qErr != "" {
		fmt.Fprintf(w, `</table></div><p class="err">%s</p>`, template.HTMLEscapeString(qErr))
	} else {
		io.WriteString(w, "</table></div>")
		footTpl.Execute(w, footData{
			pq.kind, count, haveNext, lastIdx, lastDom,
			time.Since(start).String(), q, page, page > 1, page + 1, dedup, noexp, pq.names, pq.hosts, wcMatch})
	}
	io.WriteString(w, "</body></html>")
}

// searchJSON streams the result as NDJSON - one object per line:
//
//	{"type":"status","msg":..}    phase progress during long scans
//	{"type":"row","cert_index":..,"hostnames":[..],..}   cert rows
//	{"type":"name","domain":..,"count":..,..}            names: rows
//	{"type":"end","count":..,"next_after":..,..}         terminator
//	{"type":"error","msg":..}                            on failure
//
// Selected via ?output=json or an Accept of application/json / x-ndjson.
func searchJSON(w http.ResponseWriter, r *http.Request) {
	_, after, afterd, wc, _, pq, dedup, noexp := searchArgs(r)
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	fl, _ := w.(http.Flusher)
	var mu sync.Mutex // heartbeat goroutine and emit callbacks share w
	wr := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(v)
		w.Write(b)
		w.Write([]byte{'\n'})
		if fl != nil {
			fl.Flush()
		}
	}

	qctx, qcancel := context.WithTimeout(r.Context(), *flagQTimeout)
	defer qcancel()

	done := make(chan struct{})
	defer close(done)
	go func() { // keepalive through buffering proxies during long scans
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				wr(map[string]string{"type": "hb"})
			}
		}
	}()

	start := time.Now()
	qErr, count, haveNext, lastIdx, lastDom, wcMatch := runSearch(qctx, pq, after, afterd, wc, dedup, noexp,
		func(rw row) {
			wr(struct {
				Type      string   `json:"type"`
				CertIndex uint64   `json:"cert_index"`
				Seen      string   `json:"seen"`
				NotBefore uint64   `json:"not_before"`
				NotAfter  uint64   `json:"not_after"`
				CN        string   `json:"cn"`
				Domain    string   `json:"domain"`
				Serial    string   `json:"serial_number"`
				O         string   `json:"o"`
				Hostnames []string `json:"hostnames"`
				Issuer    string   `json:"issuer,omitempty"`
			}{"row", rw.Index, rw.Seen.UTC().Format(time.RFC3339),
				rw.NotBefore, rw.NotAfter, rw.CN, rw.Domain,
				rw.Serial, rw.O, rw.Names, rw.Issuer})
		},
		func(nr nameRow) {
			v := struct {
				Type         string `json:"type"`
				Domain       string `json:"domain"`
				CertIndex    uint64 `json:"cert_index"`
				Count        uint64 `json:"count"`
				FirstSeen    string `json:"first_seen"`
				Example      string `json:"example,omitempty"`
				LastSeen     string `json:"last_seen,omitempty"`
				LastNotAfter uint64 `json:"last_not_after,omitempty"`
			}{Type: "name", Domain: nr.Domain, CertIndex: nr.Index, Count: nr.Count,
				FirstSeen: nr.FirstSeen.UTC().Format(time.RFC3339), Example: nr.Example}
			if nr.Hosts {
				v.LastSeen = nr.LastSeen.UTC().Format(time.RFC3339)
				v.LastNotAfter = nr.LastNotAfter
			}
			wr(v)
		},
		func(s string) { wr(map[string]string{"type": "status", "msg": s}) },
		func(nt string) { wr(map[string]string{"type": "notice", "msg": nt}) })

	if qErr != "" {
		wr(map[string]string{"type": "error", "msg": qErr})
		return
	}
	v := struct {
		Type      string `json:"type"`
		Kind      string `json:"kind"`
		Count     int    `json:"count"`
		Truncated bool   `json:"truncated"`
		NextAfter uint64 `json:"next_after,omitempty"`
		NextDom   string `json:"next_afterd,omitempty"`
		Wc        string `json:"wildcard_match,omitempty"`
		ElapsedMS int64  `json:"elapsed_ms"`
	}{Type: "end", Kind: pq.kind, Count: count, Truncated: haveNext,
		NextAfter: lastIdx, NextDom: lastDom, Wc: wcMatch,
		ElapsedMS: time.Since(start).Milliseconds()}
	wr(v)
}

func shortNames(js string, max int) string {
	var names []string
	if json.Unmarshal([]byte(js), &names) == nil {
		js = strings.Join(names, ", ")
	}
	if len(js) > max {
		return js[:max] + "..."
	}
	return js
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "" {
		http.NotFound(w, r)
		return
	}
	headTpl.Execute(w, formData{Base: base})
	io.WriteString(w, "</body></html>")
}

func certHandler(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/cert/")
	var fpPath string
	if i := strings.IndexByte(idStr, '/'); i >= 0 {
		// /cert/<idx>/<fp-hex> - the rest form of the composite key:
		// idx narrows the lookup, fp pins the exact certificate
		fpPath = idStr[i+1:]
		idStr = idStr[:i]
	}
	n, err := strconv.ParseUint(idStr, 10, 64)
	p := struct {
		resultPage
		Index                                         uint64
		Seen                                          string
		NotBefore, NotAfter                           uint64
		CN, O, L, ST, C, OU, Email                    string
		NamesPretty, SAN, Serial, Fingerprint, SigAlg string
		Names                                         []string
		AKI, SKI, AIA, KU, EKU, BC, CP, SCT           string
		TLD, RootDomain, CertLink                     string
		Issuer                                        string
		Candidates                                    []struct{ Fp, CN, Domains string }
	}{resultPage: resultPage{Base: base}}
	if err != nil {
		p.Err = "bad cert index"
		certTpl.Execute(w, p)
		return
	}
	// assigned here, not just in the detail path: the collision-candidates
	// page also keys its fingerprint links off .Index
	p.Index = n
	var (
		nb, na                                                                                              uint64
		ts                                                                                                  time.Time
		cn, o, l, st, c, ou, email, hn, san, ser, fp, alg, aki, ski, aia, ku, eku, bc, cp, sct, tld, rd, cl string
	)
	pw := idxPred(n)
	// fpColonForm normalizes either hex form to the stored colon form and
	// yields "" for missing/malformed input, which the bare-index path handles
	fpParam := fpColonForm(r.URL.Query().Get("fp"))
	if fpPath != "" {
		// stored fingerprints are 20-byte colon-hex (40 chars clean);
		// accept full sha256 length too for forward compatibility
		if norm := fpColonForm(fpPath); norm != "" {
			fpParam = norm
		}
	}
	qctx, qcancel := context.WithTimeout(r.Context(), *flagQTimeout)
	defer qcancel()
	if fpParam != "" {
		// fingerprinted links are unambiguous: cert_index collides across logs
		// (it is the per-log entry number), fp pins the exact certificate
		pw.where += ` AND fingerprint = ?`
		pw.args = append(pw.args, fpParam)
	} else {
		// bare-index link: count colliding certificates first. The scan is
		// narrow (certs_idx domain preseek), so uniqExact is cheap.
		var nfp uint64
		chConn.QueryRow(qctx, `SELECT uniqExact(fingerprint) FROM `+flagDBOr()+`.`+flagTableOr()+` WHERE `+pw.where, pw.args...).Scan(&nfp)
		if nfp > 1 {
			rows, qerr := chConn.Query(qctx, `SELECT fingerprint, any(cn), groupArrayDistinct(domain) FROM `+flagDBOr()+`.`+flagTableOr()+` WHERE `+pw.where+` GROUP BY fingerprint LIMIT 20`, pw.args...)
			if qerr == nil {
				defer rows.Close()
				for rows.Next() {
					var c struct {
						Fp, CN, Domains string
					}
					var doms []string
					if err := rows.Scan(&c.Fp, &c.CN, &doms); err == nil {
						c.Domains = strings.Join(doms, " ")
						p.Candidates = append(p.Candidates, c)
					}
				}
			}
			certTpl.Execute(w, p)
			return
		}
	}
	row := chConn.QueryRow(qctx,
		`SELECT cert_index, timestamp, not_before, not_after, cn, o, l, st, c, ou,
		        email_address, hostnames, subject_alt_name, serial_number, fingerprint,
		        signature_algorithm, authority_key_identifier, subject_key_identifier,
		        authority_info_access, key_usage, extended_key_usage, basic_constraints,
		        certificate_policies, ctl_signed_certificate_timestamp, tld, root_domain, cert_link, issuer
		 FROM `+flagDBOr()+`.`+flagTableOr()+` WHERE `+pw.where+` LIMIT 1`, pw.args...)
	if err := row.Scan(&p.Index, &ts, &nb, &na, &cn, &o, &l, &st, &c, &ou,
		&email, &hn, &san, &ser, &fp, &alg, &aki, &ski, &aia, &ku, &eku, &bc,
		&cp, &sct, &tld, &rd, &cl, &p.Issuer); err != nil {
		p.Err = "not found: " + err.Error()
		certTpl.Execute(w, p)
		return
	}
	p.Index, p.Seen = n, ts.UTC().Format("2006-01-02 15:04:05 UTC")
	p.NotBefore, p.NotAfter = nb, na
	p.CN, p.O, p.L, p.ST, p.C, p.OU, p.Email = cn, o, l, st, c, ou, email
	var names []string
	if json.Unmarshal([]byte(hn), &names) == nil {
		p.NamesPretty = strings.Join(names, "\n")
		p.Names = names
	} else {
		p.NamesPretty = hn
	}
	p.SAN, p.Serial, p.Fingerprint, p.SigAlg = san, ser, fp, alg
	p.AKI, p.SKI, p.AIA, p.KU, p.EKU, p.BC, p.CP, p.SCT = aki, ski, aia, ku, eku, bc, cp, sct
	p.TLD, p.RootDomain, p.CertLink = tld, rd, cl
	certTpl.Execute(w, p)
}

// --- /ca and /stats ---------------------------------------------------------

type caRow struct {
	Name      string    `json:"issuer"`
	AKI       string    `json:"aki,omitempty"`
	URL       string    `json:"aia_url,omitempty"`
	Leafs     uint64    `json:"leafs"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// caHandler serves the ca-issuers report: every issuer DN seen on leaf
// certs, enriched with AKI + AIA URL where the issuer cert was fetched.
// Both source tables are tiny - the expensive GROUP BY already ran once
// into certstream.issuer_stats.
func caHandler(w http.ResponseWriter, r *http.Request) {
	qctx, qcancel := context.WithTimeout(r.Context(), *flagQTimeout)
	defer qcancel()
	rows, err := chConn.Query(qctx,
		// issuer_stats holds one delta row per refresh batch - GROUP BY
		// name folds them into per-issuer totals.
		`SELECT s.name, ifNull(i.aki, ''), ifNull(i.url, ''),
		        sum(s.leafs), min(s.first_seen), max(s.last_seen)
		 FROM `+flagDBOr()+`.issuer_stats s
		 LEFT JOIN `+flagDBOr()+`.issuers i ON i.name = s.name
		 GROUP BY s.name, i.aki, i.url
		 ORDER BY sum(s.leafs) DESC`)
	if err != nil {
		http.Error(w, "query: "+err.Error(), 500)
		return
	}
	defer rows.Close()
	var out []caRow
	for rows.Next() {
		var c caRow
		if err := rows.Scan(&c.Name, &c.AKI, &c.URL, &c.Leafs, &c.FirstSeen, &c.LastSeen); err != nil {
			http.Error(w, "scan: "+err.Error(), 500)
			return
		}
		out = append(out, c)
	}
	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Base: base})
	io.WriteString(w, `<div class="tw"><table><tr><th>issuer</th><th>leafs</th><th>first seen</th><th>last seen</th><th>aki</th><th>aia url</th></tr>`)
	for _, c := range out {
		var b strings.Builder
		b.WriteString("<tr><td><a href=\"search?q=issuer%3A" + url.QueryEscape(issuerCN(c.Name)) + "\">" +
			template.HTMLEscapeString(c.Name) + "</a></td><td>" + fmt.Sprint(c.Leafs) + "</td><td>" +
			c.FirstSeen.Format("2006-01-02") + "</td><td>" + c.LastSeen.Format("2006-01-02") + "</td><td>")
		if c.AKI != "" {
			b.WriteString(`<a href="search?q=aki%3A` + url.QueryEscape(c.AKI) + `">` + template.HTMLEscapeString(c.AKI[:min(30, len(c.AKI))]) + "&hellip;</a>")
		}
		b.WriteString("</td><td>")
		if c.URL != "" {
			u := template.HTMLEscapeString(c.URL)
			b.WriteString(`<a href="` + u + `">` + u + "</a>")
		}
		b.WriteString("</td></tr>")
		io.WriteString(w, b.String())
	}
	io.WriteString(w, "</table></div></body></html>")
}

// statsHandler: one-shot summary of the dataset - cheap queries only:
// row/size totals from part metadata, freshness from certs_idx's PK max,
// a rough ingest-rate estimate from recently modified small parts, and
// issuer coverage from the small issuer_stats table. No full scans.
func statsHandler(w http.ResponseWriter, r *http.Request) {
	qctx, qcancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer qcancel()

	st := struct {
		TotalCerts   uint64    `json:"total_certs"`
		StorageBytes uint64    `json:"storage_bytes"`
		ActiveParts  uint64    `json:"active_parts"`
		MaxCertIndex uint64    `json:"max_cert_index"`
		LastSeen     time.Time `json:"last_seen"`
		IngestPerMin float64   `json:"ingest_rows_per_min"`
		IssuerDNs    uint64    `json:"issuer_dns"`
		IssuedLeafs  uint64    `json:"issued_leafs"`
		IssuerCover  float64   `json:"issuer_coverage"`
		TopIssuers   []caRow   `json:"top_issuers,omitempty"`
	}{}
	one := func(q string, dst []any, args ...any) {
		_ = chConn.QueryRow(qctx, q, args...).Scan(dst...)
	}
	one(`SELECT count() FROM `+flagDBOr()+`.`+flagTableOr(), []any{&st.TotalCerts})
	one(`SELECT sum(bytes_on_disk), count() FROM system.parts
	     WHERE database = ? AND `+"`table`"+` = ? AND active`,
		[]any{&st.StorageBytes, &st.ActiveParts}, flagDBOr(), flagTableOr())
	if flagIdxOr() != "" {
		one(`SELECT max(cert_index) FROM `+flagIdxOr(), []any{&st.MaxCertIndex})
	}
	if st.MaxCertIndex == 0 {
		one(`SELECT max(cert_index) FROM `+flagDBOr()+`.`+flagTableOr(), []any{&st.MaxCertIndex})
	}
	if st.MaxCertIndex > 0 {
		// newest row's insert timestamp; cert_index is only in the PK via a
		// trailing position, so reach it through certs_idx's domain seek
		if flagIdxOr() != "" {
			one(`SELECT timestamp FROM `+flagDBOr()+`.`+flagTableOr()+`
			     WHERE domain IN (SELECT domain FROM `+flagIdxOr()+`
			            WHERE cert_index = ?) AND cert_index = ? LIMIT 1`,
				[]any{&st.LastSeen}, st.MaxCertIndex, st.MaxCertIndex)
		} else {
			one(`SELECT timestamp FROM `+flagDBOr()+`.`+flagTableOr()+`
			     WHERE cert_index = ? LIMIT 1`, []any{&st.LastSeen}, st.MaxCertIndex)
		}
	}
	// ingest rate: rows in parts modified in the last 15min over the window.
	// Insert batches land as small parts; merge outputs (multi-GB, long-lived)
	// are filtered out by the size cap. Reads only system.parts - no scans.
	// cert_index is unusable here: it is a per-log entry position shared
	// across logs, so index windows do not map to insert recency.
	var recentRows uint64
	one(`SELECT sum(rows) FROM system.parts
	     WHERE active AND database = ? AND `+"`table`"+` = ?
	       AND modification_time > now() - INTERVAL 15 MINUTE AND rows <= 2000000`,
		[]any{&recentRows}, flagDBOr(), flagTableOr())
	st.IngestPerMin = float64(recentRows) / 15
	one(`SELECT uniq(name), sum(leafs) FROM `+flagDBOr()+`.issuer_stats`,
		[]any{&st.IssuerDNs, &st.IssuedLeafs})
	if st.TotalCerts > 0 {
		st.IssuerCover = float64(st.IssuedLeafs) / float64(st.TotalCerts) * 100
	}
	rows, err := chConn.Query(qctx,
		`SELECT name, sum(leafs), min(first_seen), max(last_seen)
		 FROM `+flagDBOr()+`.issuer_stats
		 GROUP BY name ORDER BY sum(leafs) DESC LIMIT 10`)
	if err == nil {
		for rows.Next() {
			var c caRow
			if rows.Scan(&c.Name, &c.Leafs, &c.FirstSeen, &c.LastSeen) == nil {
				st.TopIssuers = append(st.TopIssuers, c)
			}
		}
		rows.Close()
	}

	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Base: base})
	fmt.Fprintf(w, `<div class="tw"><table>
<tr><th>certs</th><td>%d</td></tr>
<tr><th>storage</th><td>%.1f GiB (%d parts)</td></tr>
<tr><th>max cert_index</th><td><a href="cert/%d">%d</a></td></tr>
<tr><th>last seen</th><td>%s</td></tr>
<tr><th>ingest rate (est.)</th><td>~%.0f rows/min</td></tr>
<tr><th>issuer coverage</th><td>%d DNs, %d leafs (%.1f%%)</td></tr>
</table>`,
		st.TotalCerts, float64(st.StorageBytes)/(1<<30), st.ActiveParts,
		st.MaxCertIndex, st.MaxCertIndex, st.LastSeen.Format("2006-01-02 15:04:05 UTC"),
		st.IngestPerMin, st.IssuerDNs, st.IssuedLeafs, st.IssuerCover)
	io.WriteString(w, `<h4>top issuers</h4><table><tr><th>issuer</th><th>leafs</th><th>first seen</th><th>last seen</th></tr>`)
	for _, c := range st.TopIssuers {
		fmt.Fprintf(w, `<tr><td><a href="search?q=issuer%%3A%s">%s</a></td><td>%d</td><td>%s</td><td>%s</td></tr>`,
			url.QueryEscape(issuerCN(c.Name)), template.HTMLEscapeString(c.Name),
			c.Leafs, c.FirstSeen.Format("2006-01-02"), c.LastSeen.Format("2006-01-02"))
	}
	io.WriteString(w, `</table></div><p class="hint">ingest rate is a heuristic: rows in small parts modified in the last 15min - merge activity can inflate it, batching can lag it. issuer coverage refreshes hourly via issuer-stats-refresh.timer.</p></body></html>`)
}

func wantsJSON(r *http.Request) bool {
	if r.URL.Query().Get("output") == "json" {
		return true
	}
	a := r.Header.Get("Accept")
	return strings.Contains(a, "application/json") || strings.Contains(a, "x-ndjson")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func flagDBOr() string    { return *flagDB }
func flagTableOr() string { return *flagTable }
func flagIdxOr() string {
	if *flagIdxTable == "" {
		return ""
	}
	return flagDBOr() + "." + *flagIdxTable
}
func flagDomOr() string {
	if *flagDomTable == "" {
		return ""
	}
	return flagDBOr() + "." + *flagDomTable
}

// newMux wires the application routes. Extracted from main so integration
// tests exercise the exact production routing table.
func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", indexHandler)
	mux.HandleFunc("/search", searchHandler)
	mux.HandleFunc("/cert/", certHandler)
	mux.HandleFunc("/certentry", certEntryHandler)
	mux.HandleFunc("/ca", caHandler)
	mux.HandleFunc("/stats", statsHandler)
	mux.HandleFunc("/logs", logsHandler)
	mux.HandleFunc("/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		io.WriteString(w, openapiSpec)
	})
	return mux
}

func main() {
	flag.Parse()
	base = *flagBase
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}

	chPass := *flagCHPass
	if *flagCHPassFile != "" {
		b, err := os.ReadFile(*flagCHPassFile)
		if err != nil {
			log.Fatalf("read password file: %v", err)
		}
		chPass = strings.TrimSpace(string(b))
	}

	var err error
	chConn, err = clickhouse.Open(&clickhouse.Options{
		Addr:            []string{strings.TrimPrefix(strings.TrimPrefix(*flagDSN, "tcp://"), "clickhouse://")},
		Auth:            clickhouse.Auth{Database: *flagDB, Username: *flagUser, Password: chPass},
		DialTimeout:     20 * time.Second,
		MaxOpenConns:    8,
		MaxIdleConns:    4,
		ConnMaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		log.Fatalf("clickhouse connect: %v", err)
	}

	mux := newMux()

	srv := &http.Server{
		Addr:              *flagListen,
		Handler:           stripPrefix(base, mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("ctsearch on %s (base %s)", *flagListen, base)
	log.Fatal(srv.ListenAndServe())
}

// stripPrefix makes the app mountable under a non-root path without
// rewriting every route - nginx does proxy_pass with a trailing slash,
// which already strips the prefix, so this just handles direct access.
func stripPrefix(base string, h http.Handler) http.Handler {
	if base == "/" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, base[:len(base)-1]) {
			r.URL.Path = strings.TrimPrefix(r.URL.Path, base[:len(base)-1])
			if r.URL.Path == "" {
				r.URL.Path = "/"
			}
		}
		h.ServeHTTP(w, r)
	})
}
