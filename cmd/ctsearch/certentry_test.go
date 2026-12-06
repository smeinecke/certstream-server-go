package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
)

// testChain builds a leaf+CA pair with the extensions the field extraction
// cares about, plus the RFC6962 extra_data blob wrapping both.
func testChain(t *testing.T) (leafDER, caDER, extra []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test CA", Organization: []string{"TestOrg"}},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{0xAA, 0xBB},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(200),
		Subject:      pkix.Name{CommonName: "leaf.test.example"},
		DNSNames:     []string{"leaf.test.example", "www.leaf.test.example"},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SubjectKeyId: []byte{0xCC, 0xDD},
		OCSPServer:   []string{"http://ocsp.test.example"},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	for _, der := range [][]byte{leafDER, caDER} {
		extra = append(extra, byte(len(der)>>16), byte(len(der)>>8), byte(len(der)))
		extra = append(extra, der...)
	}
	return leafDER, caDER, extra
}

// leafEntryFixture encodes the chain as a canonical RFC6962 leaf entry:
// the leaf cert inside leaf_input's MerkleTreeLeaf, the chain as a
// length-prefixed vector in extra_data. Exactly what real logs serve.
func leafEntryFixture(t *testing.T, leafDER []byte, chainDERs ...[]byte) ct.LeafEntry {
	t.Helper()
	leafInput, err := tls.Marshal(ct.MerkleTreeLeaf{
		Version:  ct.V1,
		LeafType: ct.TimestampedEntryLeafType,
		TimestampedEntry: &ct.TimestampedEntry{
			Timestamp:  1700000000000,
			EntryType:  ct.X509LogEntryType,
			X509Entry:  &ct.ASN1Cert{Data: leafDER},
			Extensions: ct.CTExtensions{},
		},
	})
	if err != nil {
		t.Fatalf("marshal leaf input: %v", err)
	}
	chain := ct.CertificateChain{}
	for _, der := range chainDERs {
		chain.Entries = append(chain.Entries, ct.ASN1Cert{Data: der})
	}
	extraData, err := tls.Marshal(chain)
	if err != nil {
		t.Fatalf("marshal chain: %v", err)
	}
	return ct.LeafEntry{LeafInput: leafInput, ExtraData: extraData}
}

func fieldMap(fields []certField) map[string]string {
	m := map[string]string{}
	for _, f := range fields {
		m[f.K] = f.V
	}
	return m
}

func TestEntryFromLeaf(t *testing.T) {
	leafDER, caDER, _ := testChain(t)
	entry := leafEntryFixture(t, leafDER, caDER)

	ce := entryFromLeaf(&entry)
	if ce.Err != "" {
		t.Fatalf("unexpected error: %s", ce.Err)
	}
	if ce.ChainLen != 2 {
		t.Errorf("chain len %d, want 2", ce.ChainLen)
	}
	if len(ce.Chain) != 1 {
		t.Fatalf("%d chain entries, want 1 (ca only - leaf is not part of chain)", len(ce.Chain))
	}
	// chain cert must parse as the CA - the production regression parsed
	// vector-length bytes as cert DER and rendered asn1 structure errors
	cm := fieldMap(ce.Chain[0])
	if cm["subject"] == "" || !strings.Contains(cm["subject"], "Test CA") {
		t.Errorf("chain cert subject %q, want Test CA", cm["subject"])
	}
	if ce.Precert {
		t.Error("x509 entry misdetected as precert")
	}
	if len(ce.Leaf) == 0 {
		t.Error("leaf fields empty")
	}

	// garbage input must error, not panic
	bad := ct.LeafEntry{LeafInput: []byte{0, 1, 2}, ExtraData: []byte{9, 9}}
	if ce2 := entryFromLeaf(&bad); ce2.Err == "" {
		t.Error("garbage leaf input must produce an error")
	}
}

func TestCertFieldsLeafAndChain(t *testing.T) {
	leafDER, caDER, _ := testChain(t)
	leaf, err := ctx509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	lf := fieldMap(certFields(leaf, leafDER, true))

	// the leaf view is deliberately sparse: everything the db detail table
	// already renders must NOT be duplicated here
	if lf["public key"] != "ECDSA P-256" {
		t.Errorf("pubkey %q", lf["public key"])
	}
	if lf["version"] != "v3" {
		t.Errorf("version %q", lf["version"])
	}
	if len(lf["sha1 (der)"]) != 40 {
		t.Errorf("sha1 len %d", len(lf["sha1 (der)"]))
	}
	if _, err := hex.DecodeString(lf["sha1 (der)"]); err != nil {
		t.Error("sha1 not hex")
	}
	for _, dup := range []string{"serial", "subject", "issuer", "dns sans", "key usage",
		"ext key usage", "ocsp", "not before", "sha256 (der)", "basic constraints"} {
		if _, ok := lf[dup]; ok {
			t.Errorf("leaf duplicates db-rendered field %q", dup)
		}
	}

	ca, err := ctx509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	cf := fieldMap(certFields(ca, caDER, false))
	if cf["basic constraints"] != "CA, pathlen:0" && cf["basic constraints"] != "CA" {
		t.Errorf("ca basic constraints %q", cf["basic constraints"])
	}
	if cf["key usage"] == "" {
		t.Error("chain cert missing key usage")
	}
	if _, ok := cf["subject"]; !ok {
		t.Error("chain view missing subject")
	}
	// serial 100 = 0x64 single byte
	if cf["serial"] != "64" {
		t.Errorf("chain serial %q", cf["serial"])
	}
}

func TestIsPrecert(t *testing.T) {
	leafDER, _, _ := testChain(t)
	leaf, _ := ctx509.ParseCertificate(leafDER)
	if isPrecert(leaf) {
		t.Error("plain cert misdetected as precert")
	}
}

func TestCertEntryLRU(t *testing.T) {
	c := newLRUCache(3)
	mk := func() *certEntry { return &certEntry{ChainLen: 1} }
	c.add("a", mk())
	c.add("b", mk())
	c.add("c", mk())
	// touch a - b becomes the lru victim
	if _, ok := c.get("a"); !ok {
		t.Fatal("a missing")
	}
	c.add("d", mk())
	if _, ok := c.get("b"); ok {
		t.Error("b should have been evicted as least-recently-used")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := c.get(k); !ok {
			t.Errorf("%s should survive eviction", k)
		}
	}
	// overflow stays bounded under churn
	for i := 0; i < 50; i++ {
		c.add(string(rune('A'+i)), mk())
	}
	if c.ll.Len() != 3 {
		t.Errorf("cache size %d, want cap 3", c.ll.Len())
	}
}

func TestChainMemoization(t *testing.T) {
	chainCache.Lock()
	chainCache.m = map[string][]certField{}
	chainCache.Unlock()
	chainParses = 0

	_, caDER, _ := testChain(t)
	f1 := chainCertFields(caDER)
	parsesAfterFirst := chainParses
	if parsesAfterFirst != 1 {
		t.Fatalf("first parse count %d, want 1", parsesAfterFirst)
	}
	f2 := chainCertFields(caDER)
	if chainParses != 1 {
		t.Errorf("second lookup reparsed: count %d, want 1", chainParses)
	}
	// memoized identity: same backing slice returned, not a copy
	if &f1[0] != &f2[0] {
		t.Error("memoized lookup must return the shared slice")
	}
}
