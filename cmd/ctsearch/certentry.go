package main

// certentry.go - async enrichment endpoint for the cert detail page.
//
// certs rows carry cert_link: the exact get-entries URL of the log entry
// (RFC6962 logs only - tiled ingestion leaves it empty). The browser cannot
// fetch cross-origin (CT logs send no CORS headers), so this endpoint proxies
// the fetch server-side, parses the leaf certificate and returns JSON the
// detail page merges in async.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"sync"
	"time"

	ctx509 "github.com/google/certificate-transparency-go/x509"
)

type certEntry struct {
	Sha256    string   `json:"sha256"`
	SigAlg    string   `json:"signature_algorithm"`
	PubKey    string   `json:"public_key"`
	IssuerDN  string   `json:"issuer_dn"`
	SubjectDN string   `json:"subject_dn"`
	DNSNames  []string `json:"dns_names"`
	IPs       []string `json:"ips"`
	Emails    []string `json:"emails,omitempty"`
	ChainLen  int      `json:"chain_length"`
	Precert   bool     `json:"precert"`
	SourceURL string   `json:"source_url"`
	Err       string   `json:"error,omitempty"`
}

var ceCache = struct {
	sync.Mutex
	m map[uint64]*certEntry
}{m: map[uint64]*certEntry{}}

// getEntriesResp mirrors the RFC6962 get-entries response shape.
type getEntriesResp struct {
	Entries []struct {
		LeafInput string `json:"leaf_input"`
		ExtraData string `json:"extra_data"`
	} `json:"entries"`
}

func certEntryHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var idx uint64
	if _, err := fmt.Sscan(r.URL.Query().Get("idx"), &idx); err != nil || idx == 0 {
		json.NewEncoder(w).Encode(certEntry{Err: "bad idx"})
		return
	}

	ceCache.Lock()
	if ce, ok := ceCache.m[idx]; ok {
		ceCache.Unlock()
		json.NewEncoder(w).Encode(ce)
		return
	}
	ceCache.Unlock()

	ce := fetchCertEntry(r.Context(), idx)
	ceCache.Lock()
	if len(ceCache.m) > 512 { // crude cap - drop everything, it refills
		ceCache.m = map[uint64]*certEntry{}
	}
	ceCache.m[idx] = ce
	ceCache.Unlock()
	json.NewEncoder(w).Encode(ce)
}

func fetchCertEntry(ctx context.Context, idx uint64) *certEntry {
	ce := &certEntry{}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var link string
	row := chConn.QueryRow(qctx,
		// idx is uint64 parsed from the request - inlining is injection-safe and avoids
		// the ? placeholder, which breaks against CH 26 server-side parameter binding
		`SELECT cert_link FROM `+flagDBOr()+`.`+flagTableOr()+` WHERE cert_index = `+strconv.FormatUint(idx, 10)+` AND cert_link != '' LIMIT 1`)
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
	var ger getEntriesResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ger); err != nil || len(ger.Entries) == 0 {
		ce.Err = "malformed get-entries response"
		return ce
	}

	// extra_data: uint24 length-prefixed certs, first is the leaf
	// (x509 entries: leaf cert; precert entries: the precert itself).
	raw, err := base64.StdEncoding.DecodeString(ger.Entries[0].ExtraData)
	if err != nil || len(raw) < 3 {
		ce.Err = "bad extra_data"
		return ce
	}
	l := int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2])
	if len(raw) < 3+l {
		ce.Err = "truncated chain data"
		return ce
	}
	der := raw[3 : 3+l]
	ce.Sha256 = hex.EncodeToString(func() []byte { h := sha256.Sum256(der); return h[:] }())

	cert, err := ctx509.ParseCertificate(der)
	if err != nil {
		ce.Err = "x509 parse: " + err.Error()
		return ce
	}
	ce.SigAlg = cert.SignatureAlgorithm.String()
	ce.PubKey = fmt.Sprintf("%v", cert.PublicKeyAlgorithm)
	ce.IssuerDN = cert.Issuer.String()
	ce.SubjectDN = cert.Subject.String()
	ce.DNSNames = cert.DNSNames
	for _, ip := range cert.IPAddresses {
		ce.IPs = append(ce.IPs, ip.String())
	}
	ce.Emails = cert.EmailAddresses
	ce.Precert = false // detection via ct poison extension omitted - informational only
	// count chain certs by walking length prefixes
	n, off := 0, 0
	for off+3 <= len(raw) {
		cl := int(raw[off])<<16 | int(raw[off+1])<<8 | int(raw[off+2])
		if cl <= 0 || off+3+cl > len(raw) {
			break
		}
		n++
		off += 3 + cl
	}
	ce.ChainLen = n
	return ce
}
