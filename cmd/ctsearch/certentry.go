package main

// certentry.go - async enrichment endpoint for the cert detail page.
//
// certs rows carry cert_link: the exact get-entries URL of the log entry
// (RFC6962 logs only - tiled ingestion leaves it empty). The browser cannot
// fetch cross-origin (CT logs send no CORS headers), so this endpoint proxies
// the fetch server-side, parses the leaf certificate and returns JSON the
// detail page merges in async.

import (
	"container/list"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"sync"
	"time"

	ct "github.com/google/certificate-transparency-go"
	ctx509 "github.com/google/certificate-transparency-go/x509"
)

// certField is a display-ready key/value pair. The endpoint exists solely
// to feed the detail page, so the server formats values once and the page
// renders generically - no per-field logic (and no per-field escaping bugs)
// in the browser.
type certField struct {
	K string `json:"k"`
	V string `json:"v"`
}

type certEntry struct {
	Leaf      []certField   `json:"leaf"`
	Chain     [][]certField `json:"chain"`
	ChainLen  int           `json:"chain_length"`
	Precert   bool          `json:"precert"`
	SourceURL string        `json:"source_url"`
	Err       string        `json:"error,omitempty"`
}

// ceCache is a size-bounded LRU: cert data is immutable so entries never
// expire, but hot entries must survive heavy browsing - the previous
// wipe-everything-at-cap behavior repeatedly dropped exactly the entries
// (and shared chains) a session was actively using.
type lruCache struct {
	sync.Mutex
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

type lruEntry struct {
	key string
	ce  *certEntry
}

func newLRUCache(capacity int) *lruCache {
	return &lruCache{cap: capacity, ll: list.New(), items: map[string]*list.Element{}}
}

func (c *lruCache) get(key string) (*certEntry, bool) {
	c.Lock()
	defer c.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return el.Value.(*lruEntry).ce, true
}

func (c *lruCache) add(key string, ce *certEntry) {
	c.Lock()
	defer c.Unlock()
	if el, ok := c.items[key]; ok {
		el.Value.(*lruEntry).ce = ce
		c.ll.MoveToFront(el)
		return
	}
	c.items[key] = c.ll.PushFront(&lruEntry{key, ce})
	for c.ll.Len() > c.cap {
		back := c.ll.Back()
		delete(c.items, back.Value.(*lruEntry).key)
		c.ll.Remove(back)
	}
}

var ceCache = newLRUCache(512)

// chainCache memoizes parsed chain-certificate display fields keyed by the
// cert's sha256. The same intermediates appear in millions of entries; the
// bytes ride along in every entry fetch regardless, but parsing and field
// extraction are paid only once per unique cert. Chain certs number in the
// hundreds globally, so a flat cap with stop-caching behavior is fine - the
// hot set is small and resident long before the cap is ever reached.
var chainCache = struct {
	sync.Mutex
	m map[string][]certField
}{m: map[string][]certField{}}

const chainCacheCap = 2000


func certEntryHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var idx uint64
	if _, err := fmt.Sscan(r.URL.Query().Get("idx"), &idx); err != nil || idx == 0 {
		json.NewEncoder(w).Encode(certEntry{Err: "bad idx"})
		return
	}
	fp := r.URL.Query().Get("fp")

	key := fmt.Sprintf("%d|%s", idx, fp)
	if ce, ok := ceCache.get(key); ok {
		json.NewEncoder(w).Encode(ce)
		return
	}

	ce := fetchCertEntry(r.Context(), idx, fp)
	// only successful results are cached: cert data is immutable so hits never
	// expire, but failures (timeouts under load, a log being down) are
	// transient - caching them permanently poisoned every first-hit cert
	if ce.Err == "" {
		ceCache.add(key, ce)
	}
	json.NewEncoder(w).Encode(ce)
}

func fetchCertEntry(ctx context.Context, idx uint64, fp string) *certEntry {
	ce := &certEntry{}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var link string
	// fp disambiguates: cert_index is per-log, so collisions across logs are
	// common and the wrong victim's cert_link would fetch the wrong cert
	where := idxPred(idx).where
	args := idxPred(idx).args
	if fp != "" {
		// the js passes the colonless path form; stored fingerprints are
		// uppercase colon-separated - normalize or nothing ever matches
		fp = fpColonForm(fp)
		if fp == "" {
			ce.Err = "malformed fp"
			return ce
		}
		where += ` AND fingerprint = ?`
		args = append(args, fp)
	}
	row := chConn.QueryRow(qctx,
		`SELECT cert_link FROM `+flagDBOr()+`.`+flagTableOr()+` WHERE `+where+` AND cert_link != '' LIMIT 1`, args...)
	if err := row.Scan(&link); err != nil {
		ce.Err = "no cert_link - tiled-log entries do not carry one"
		return ce
	}
	ce.SourceURL = link

	fctx, fcancel := context.WithTimeout(ctx, 8*time.Second)
	defer fcancel()
	req, err := http.NewRequestWithContext(fctx, "GET", link, nil)
	if err != nil {
		ce.Err = err.Error()
		return ce
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		ce.Err = "log fetch: " + err.Error()
		return ce
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		ce.Err = fmt.Sprintf("log answered http %d - retired or rate-limited", resp.StatusCode)
		return ce
	}
	var ger struct {
		Entries []ct.LeafEntry `json:"entries"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ger); err != nil || len(ger.Entries) == 0 {
		ce.Err = "malformed get-entries response"
		return ce
	}
	ce2 := entryFromLeaf(&ger.Entries[0])
	ce.Leaf = ce2.Leaf
	ce.Chain = ce2.Chain
	ce.ChainLen = ce2.ChainLen
	ce.Precert = ce2.Precert
	ce.Err = ce2.Err
	return ce
}

// entryFromLeaf parses one RFC6962 leaf entry (leaf_input + extra_data) via
// the canonical ct-go structures. Crucially this is NOT a flat walk of
// length-prefixed certs: for x509 entries the leaf lives in leaf_input and
// extra_data is a length-prefixed chain vector; for precerts extra_data is
// the precert followed by the chain vector. Hand-parsing either layout as
// the other misaligns every cert boundary - the reason production chains
// rendered asn1 structure errors.
func entryFromLeaf(entry *ct.LeafEntry) *certEntry {
	ce := &certEntry{}
	raw, err := ct.RawLogEntryFromLeaf(0, entry)
	if err != nil {
		ce.Err = "leaf parse: " + err.Error()
		return ce
	}
	ce.Precert = raw.Leaf.TimestampedEntry.EntryType == ct.PrecertLogEntryType

	ders := [][]byte{raw.Cert.Data}
	for _, c := range raw.Chain {
		ders = append(ders, c.Data)
	}
	ce.ChainLen = len(ders)

	leaf, err := ctx509.ParseCertificate(ders[0])
	if err != nil {
		ce.Err = "x509 parse: " + err.Error()
		return ce
	}
	if isPrecert(leaf) {
		ce.Precert = true
	}
	ce.Leaf = certFields(leaf, ders[0], true)

	// chain details, capped - pathological chains exist and the table is
	// display-bound anyway; ChainLen still reports the true count
	const chainCap = 10
	for _, der := range ders[1:] {
		if len(ce.Chain) >= chainCap {
			break
		}
		ce.Chain = append(ce.Chain, chainCertFields(der))
	}
	return ce
}

// chainParses counts actual x509 parse+extract operations - test-visible
// proof the memoization works.
var chainParses int

// chainCertFields returns display fields for a chain certificate, memoized
// by the cert's sha256 - intermediates repeat across millions of entries.
func chainCertFields(der []byte) []certField {
	sum := sha256.Sum256(der)
	k := hex.EncodeToString(sum[:])
	chainCache.Lock()
	if f, ok := chainCache.m[k]; ok {
		chainCache.Unlock()
		return f
	}
	chainCache.Unlock()

	c, err := ctx509.ParseCertificate(der)
	if err != nil {
		return []certField{{"parse error", err.Error()}}
	}
	f := certFields(c, der, false)
	chainCache.Lock()
	chainParses++
	if len(chainCache.m) < chainCacheCap {
		chainCache.m[k] = f
	}
	chainCache.Unlock()
	return f
}

func isPrecert(c *ctx509.Certificate) bool {
	for _, ext := range c.Extensions {
		if ext.Id.Equal(ctx509.OIDExtensionCTPoison) {
			return true
		}
	}
	return false
}

// certFields extracts the display field set of one certificate. Chain
// certs get the full treatment - nothing about them exists in the db. The
// leaf is deliberately limited to what the detail page's db table cannot
// show: serial/validity/usage/SANs/AIA/etc are already rendered there, and
// the sha256 der fingerprint is the fingerprint column itself.
func certFields(c *ctx509.Certificate, der []byte, leaf bool) []certField {
	if leaf {
		sum1 := sha1.Sum(der)
		f := []certField{
			{"sha1 (der)", hex.EncodeToString(sum1[:])},
			{"version", fmt.Sprintf("v%d", c.Version)},
			{"public key", pubKeyDesc(c)},
		}
		if len(c.CRLDistributionPoints) > 0 {
			f = append(f, certField{"crl distribution points", strings.Join(c.CRLDistributionPoints, ", ")})
		}
		if isPrecert(c) {
			f = append(f, certField{"ct poison", "present - this is a precertificate"})
		}
		return f
	}

	sum256 := sha256.Sum256(der)
	f := []certField{
		{"sha256 (der)", hex.EncodeToString(sum256[:])},
		{"subject", c.Subject.String()},
		{"issuer", c.Issuer.String()},
		{"serial", colonHex(c.SerialNumber.Bytes())},
		{"version", fmt.Sprintf("v%d", c.Version)},
		{"signature algorithm", c.SignatureAlgorithm.String()},
		{"public key", pubKeyDesc(c)},
		{"not before", c.NotBefore.UTC().Format("2006-01-02 15:04:05 UTC")},
		{"not after", c.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC")},
	}
	if c.BasicConstraintsValid {
		bc := "end-entity"
		if c.IsCA {
			bc = "CA"
			if c.MaxPathLen >= 0 {
				bc += fmt.Sprintf(", pathlen:%d", c.MaxPathLen)
			}
		}
		f = append(f, certField{"basic constraints", bc})
	}
	if len(c.SubjectKeyId) > 0 {
		f = append(f, certField{"subject key id", colonHex(c.SubjectKeyId)})
	}
	if len(c.AuthorityKeyId) > 0 {
		f = append(f, certField{"authority key id", colonHex(c.AuthorityKeyId)})
	}
	if len(c.DNSNames) > 0 {
		f = append(f, certField{"dns sans", strings.Join(c.DNSNames, ", ")})
	}
	if ku := keyUsageNames(c.KeyUsage); ku != "" {
		f = append(f, certField{"key usage", ku})
	}
	if eku := extKeyUsageNames(c.ExtKeyUsage); eku != "" {
		f = append(f, certField{"ext key usage", eku})
	}
	return f
}

func colonHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(h[i : i+2])
	}
	return out.String()
}

func pubKeyDesc(c *ctx509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bit", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func keyUsageNames(ku ctx509.KeyUsage) string {
	names := []struct {
		bit  ctx509.KeyUsage
		name string
	}{
		{ctx509.KeyUsageDigitalSignature, "digital signature"},
		{ctx509.KeyUsageContentCommitment, "content commitment"},
		{ctx509.KeyUsageKeyEncipherment, "key encipherment"},
		{ctx509.KeyUsageDataEncipherment, "data encipherment"},
		{ctx509.KeyUsageKeyAgreement, "key agreement"},
		{ctx509.KeyUsageCertSign, "cert sign"},
		{ctx509.KeyUsageCRLSign, "crl sign"},
		{ctx509.KeyUsageEncipherOnly, "encipher only"},
		{ctx509.KeyUsageDecipherOnly, "decipher only"},
	}
	var out []string
	for _, n := range names {
		if ku&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return strings.Join(out, ", ")
}

func extKeyUsageNames(ekus []ctx509.ExtKeyUsage) string {
	names := map[ctx509.ExtKeyUsage]string{
		ctx509.ExtKeyUsageAny:             "any",
		ctx509.ExtKeyUsageServerAuth:      "server auth",
		ctx509.ExtKeyUsageClientAuth:      "client auth",
		ctx509.ExtKeyUsageCodeSigning:     "code signing",
		ctx509.ExtKeyUsageEmailProtection: "email protection",
		ctx509.ExtKeyUsageTimeStamping:    "time stamping",
		ctx509.ExtKeyUsageOCSPSigning:     "ocsp signing",
	}
	var out []string
	for _, e := range ekus {
		if n, ok := names[e]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("eku %d", int(e)))
		}
	}
	return strings.Join(out, ", ")
}
