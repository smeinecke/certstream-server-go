package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUIFeatureTemplatesExecute(t *testing.T) {
	var b strings.Builder
	fd := formData{Query: "example.com", Base: "/ct/", Dedup: "1", Noexp: true, Watch: true, Wc: "*.example.com", Active: "search"}
	for name, exec := range map[string]func() error{
		"head":        func() error { return headTpl.Execute(&b, fd) },
		"searchPanel": func() error { return searchPanelTpl.Execute(&b, fd) },
	} {
		b.Reset()
		if err := exec(); err != nil {
			t.Fatalf("%s execute: %v", name, err)
		}
		if b.Len() == 0 {
			t.Fatalf("%s rendered empty", name)
		}
	}
}

func TestStatsTemplateChartsRenderCSSValues(t *testing.T) {
	v15, v1h, v24 := 18400.0, 15700.0, 12800.0
	total := uint64(1024 * 1024 * 1024)
	count := 106
	age := int64(42)
	st := statsResponse{
		TotalCerts:             1420000000,
		StorageBytes:           700 * 1024 * 1024,
		ActiveParts:            18,
		MaxCertIndex:           7812441209,
		LastSeen:               time.Date(2026, 12, 6, 15, 12, 0, 0, time.UTC),
		IngestPerMin:           v15,
		Ingest15m:              &v15,
		Ingest1h:               &v1h,
		Ingest24h:              &v24,
		IngestMax:              v15,
		IssuerDNs:              120,
		IssuedLeafs:            1240000000,
		IssuerCover:            87.3,
		TableStorageOK:         true,
		TotalStorageBytes:      &total,
		MonitoredLogCount:      &count,
		RecoveryFileAgeSeconds: &age,
		TableStorage: []tableStorage{
			{Name: "certs", Rows: 100, ActiveParts: 2, BytesOnDisk: 768 * 1024 * 1024, CompressedBytes: 700 * 1024 * 1024, SharePct: 75},
			{Name: "certs_idx", Rows: 100, ActiveParts: 2, BytesOnDisk: 256 * 1024 * 1024, CompressedBytes: 240 * 1024 * 1024, SharePct: 25},
		},
		TopIssuers: []caRow{{
			Name: "/CN=Test CA", Leafs: 620000000, SharePct: 50,
			FirstSeen: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			LastSeen:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}},
		MaxIssuerLeafs: 620000000,
	}
	var b strings.Builder
	if err := statsTpl.Execute(&b, st); err != nil {
		t.Fatalf("statsTpl execute: %v", err)
	}
	out := b.String()
	for _, want := range []string{
		"background:conic-gradient",
		"width:75.00%",
		"height:100.00%",
		"50.0%",
		"106 CT logs",
		"certs_idx",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stats output lacks %q", want)
		}
	}
	if strings.Contains(out, "ZgotmplZ") {
		t.Error("stats output contains Go template CSS filter placeholder ZgotmplZ")
	}
}

func TestLogsTemplateProgressAndMeasuredZero(t *testing.T) {
	zero := 0.0
	full := 100.0
	page := struct {
		Entries         []logEntry
		NoData          bool
		Path            string
		Total           int
		WithinThreshold int
		Lagging         int
		ProbeFailed     int
	}{
		Entries: []logEntry{{
			Operator: "TestOp", URL: "log.example/zero", Position: 0, TreeSize: 100,
			Coverage: "0.0%", CoveragePct: &zero, TrueCov: "0.0%", TrueCovPct: &zero, SthOK: true,
		}, {
			Operator: "TestOp", URL: "log.example/full", Position: 100, TreeSize: 100,
			Coverage: "100.0%", CoveragePct: &full, TrueCov: "100.0%", TrueCovPct: &full, SthOK: true,
		}},
		Path: "/tmp/ct_index.json", Total: 1, WithinThreshold: 1,
	}
	var b strings.Builder
	if err := logsTpl.Execute(&b, page); err != nil {
		t.Fatalf("logsTpl execute: %v", err)
	}
	out := b.String()
	for _, want := range []string{"role=\"progressbar\"", "aria-valuenow=\"0.0\"", "width:0.00%", "0.0%", "width:100.00%"} {
		if !strings.Contains(out, want) {
			t.Errorf("logs output lacks %q", want)
		}
	}
}

func TestUIFormattingAndClampHelpers(t *testing.T) {
	if got := cssPct(120); got != "100.00%" {
		t.Errorf("cssPct clamp high = %q", got)
	}
	if got := cssPct(-2); got != "0.00%" {
		t.Errorf("cssPct clamp low = %q", got)
	}
	if got := commaUint(1234567); got != "1,234,567" {
		t.Errorf("commaUint = %q", got)
	}
	if got := formatBytes(3 * 1024 * 1024 * 1024); got != "3.0 GiB" {
		t.Errorf("formatBytes = %q", got)
	}
	if got := formatAge(3661); got != "1h 1m" {
		t.Errorf("formatAge = %q", got)
	}
}

func TestEmbeddedStylesheetGenerated(t *testing.T) {
	if len(appCSS) < 1000 {
		t.Fatalf("embedded app.css suspiciously small: %d bytes", len(appCSS))
	}
	for _, want := range []string{".ui-card", ".dark", ".font-sans"} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("embedded app.css lacks %s", want)
		}
	}
}

func TestAppCSSRouteDirectAndPrefixed(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    http.Handler
		path string
	}{
		{"direct", newMux(), "/app.css"},
		{"prefixed", stripPrefix("/ct/", newMux()), "/ct/app.css"},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status %d", tc.name, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/css; charset=utf-8" {
			t.Fatalf("%s content-type %q", tc.name, ct)
		}
		if !strings.Contains(rec.Body.String(), ".ui-card") {
			t.Fatalf("%s response lacks generated utility css", tc.name)
		}
		if rec.Header().Get("ETag") == "" {
			t.Fatalf("%s response lacks ETag", tc.name)
		}
	}

	req := httptest.NewRequest("GET", "/app.css", nil)
	req.Header.Set("If-None-Match", appCSSETag)
	rec := httptest.NewRecorder()
	newMux().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("etag reuse status %d, want 304", rec.Code)
	}
}

func TestRecoverySnapshotStates(t *testing.T) {
	dir := t.TempDir()
	valid := dir + "/ct_index.json"
	if err := os.WriteFile(valid, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	count, age := recoverySnapshot(valid)
	if count == nil || *count != 0 {
		t.Errorf("valid empty map count %v, want present zero", count)
	}
	if age == nil {
		t.Error("valid file age missing")
	}

	malformed := dir + "/bad.json"
	if err := os.WriteFile(malformed, []byte(`not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	count, age = recoverySnapshot(malformed)
	if count != nil {
		t.Error("malformed recovery file must not publish count")
	}
	if age == nil {
		t.Error("malformed but existing file should still publish age")
	}

	count, age = recoverySnapshot(dir + "/missing.json")
	if count != nil || age != nil {
		t.Error("missing recovery file must leave count and age unavailable")
	}
}
