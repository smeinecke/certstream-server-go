package main

// Browser-level e2e tests: real chrome (chromedp) against the real mux
// backed by the shared dockerized ClickHouse fixture. Covers the client
// behavior httptest cannot reach: SSE row streaming, cert enrichment
// fetch+render, the sessionStorage cursor stack behind prev, watch mode.
//
// Opt-in: CTSEARCH_E2E=1. Enabled-but-missing chrome or docker must FAIL,
// never silently skip.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func requireE2E(t *testing.T) {
	t.Helper()
	if os.Getenv("CTSEARCH_E2E") != "1" {
		t.Skip("e2e tests disabled - set CTSEARCH_E2E=1 (needs docker + chrome)")
	}
	requireIntegration(t)
	if _, err := os.Stat(chromePath()); err != nil {
		t.Fatalf("CTSEARCH_E2E=1 but no chrome at %s: %v", chromePath(), err)
	}
}

func chromePath() string {
	if p := os.Getenv("CTSEARCH_CHROME"); p != "" {
		return p
	}
	return "/usr/bin/google-chrome"
}

// newBrowser starts a headless chrome instance per test - isolation beats
// the couple of seconds of startup cost.
func newBrowser(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chromePath()),
		chromedp.Flag("no-sandbox", true), // CI containers and root-run dev boxes
		chromedp.Flag("disable-gpu", true),
	)
	allocCtx, acancel := chromedp.NewExecAllocator(context.Background(), opts...)
	ctx, cancel := chromedp.NewContext(allocCtx)
	return ctx, func() { cancel(); acancel() }
}

// waitJS polls a boolean JS expression in the page until true or timeout.
func waitJS(t *testing.T, ctx context.Context, expr string, timeout time.Duration, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var ok bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &ok)); err == nil && ok {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func evalStr(t *testing.T, ctx context.Context, expr string) string {
	t.Helper()
	var s string
	if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &s)); err != nil {
		t.Fatalf("eval %q: %v", expr, err)
	}
	return s
}

func clickLinkText(t *testing.T, ctx context.Context, text string) {
	t.Helper()
	js := fmt.Sprintf(`(function(){
		var a=[...document.querySelectorAll('a')].find(a=>a.textContent.includes(%q));
		if(!a)return 'missing';
		a.click();
		return 'clicked'})()`, text)
	r := evalStr(t, ctx, js)
	if r != "clicked" {
		t.Fatalf("link %q not found on page", text)
	}
}

func navigate(t *testing.T, ctx context.Context, rawurl string) {
	t.Helper()
	if err := chromedp.Run(ctx, chromedp.Navigate(rawurl)); err != nil {
		t.Fatalf("navigate %s: %v", rawurl, err)
	}
}

const firstRowExpr = `(document.querySelector('#rt tr')||{innerHTML:''}).innerHTML`
const rowCountExpr = `document.querySelectorAll('#rt tr').length`

// TestE2ECertEnrichment drives the cert detail enrichment path end to end:
// a fixture row carrying a cert_link at a fake RFC6962 log, the page's own
// JS fetching certentry, and the rendered DOM gaining the parsed cert data.
func TestE2ECertEnrichment(t *testing.T) {
	requireE2E(t)

	// a real leaf+ca chain in canonical RFC6962 encoding: leaf cert inside
	// leaf_input, chain vector in extra_data - exactly what real logs serve
	leafDER, caDER, _ := testChain(t)
	entry := leafEntryFixture(t, leafDER, caDER)
	fakeLog := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"entries":[{"leaf_input":%q,"extra_data":%q}]}`,
			base64.StdEncoding.EncodeToString(entry.LeafInput),
			base64.StdEncoding.EncodeToString(entry.ExtraData))
	}))
	defer fakeLog.Close()

	// distinct issuer/domain so other tests never count these rows
	ctx := context.Background()
	err := insertFixtures(ctx, []fixtureRow{{
		Idx: 6001, Domain: "enrich.e2e.example", Hostnames: []string{"enrich.e2e.example"},
		CN: "enrich.e2e.example", O: "E2E Corp", Issuer: "E2E Enrichment CA",
		FP: fp20(0x60), Serial: "E2E01", NotBefore: 1700000000, NotAfter: 1800000000,
		Timestamp: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		CertLink:  fakeLog.URL + "/ct/v1/get-entries?start=6000&end=6000",
		TLD:       "example", Root: "e2e.example",
	}})
	if err != nil {
		t.Fatalf("insert enrichment row: %v", err)
	}

	srv := serveMux(t)
	bctx, bcancel := newBrowser(t)
	defer bcancel()

	navigate(t, bctx, srv.URL+"/cert/6001/"+fphex(fp20(0x60)))
	// the enrichment div fills asynchronously - either with cert data or an
	// error hint; the parsed SAN proves the full pipeline round-tripped
	waitJS(t, bctx, `(document.getElementById('enrich')||{innerHTML:''}).innerHTML.includes('sha1 (der)')`, 15*time.Second, "enrichment render")
	h := evalStr(t, bctx, `document.getElementById('enrich').innerHTML`)
	if len(h) < 100 {
		t.Errorf("enrichment content suspiciously small: %q", h)
	}
	if strings.Contains(h, "leaf.test.example") {
		t.Error("enrichment duplicates db-rendered SAN data")
	}
	// full-detail rows and the chain section must render
	for _, want := range []string{"public key", "version", "chain (2 certificates)", "Test CA", "basic constraints"} {
		if !strings.Contains(h, want) {
			t.Errorf("enrichment missing %q", want)
		}
	}
}

// TestE2EPaginationCursorStack drives the real browser pagination flow:
// SSE-streamed rows, two next-page hops, then prev, which must restore the
// exact middle page through the sessionStorage cursor stack.
func TestE2EPaginationCursorStack(t *testing.T) {
	requireE2E(t)
	old := *flagLimit
	*flagLimit = 5
	t.Cleanup(func() { *flagLimit = old })

	srv := serveMux(t)
	bctx, bcancel := newBrowser(t)
	defer bcancel()

	navigate(t, bctx, srv.URL+"/search?q=pagetest.example.com")

	// rows stream via SSE; the footer (with the next link) renders only after
	// the query completes - its presence is the completion signal
	waitJS(t, bctx, `[...document.querySelectorAll('a')].some(a=>a.textContent.includes('next page'))`, 15*time.Second, "page 1 completion")
	page1 := evalStr(t, bctx, firstRowExpr)
	if page1 == "" {
		t.Fatal("page 1 has no rows")
	}

	clickLinkText(t, bctx, "next page")
	// race-free transition detection: first row content must CHANGE -
	// polling any other property risks matching the not-yet-navigated page
	waitJS(t, bctx, fmt.Sprintf("%s!==''&&%s!==%q", firstRowExpr, firstRowExpr, page1), 15*time.Second, "page 2 rows")
	page2 := evalStr(t, bctx, firstRowExpr)

	clickLinkText(t, bctx, "next page")
	waitJS(t, bctx, fmt.Sprintf("%s!==''&&%s!==%q", firstRowExpr, firstRowExpr, page2), 15*time.Second, "page 3 rows")
	page3 := evalStr(t, bctx, firstRowExpr)

	if page1 == page2 || page2 == page3 || page1 == page3 {
		t.Fatalf("pages not distinct: %q / %q / %q", page1[:40], page2[:40], page3[:40])
	}

	// prev is the sessionStorage cursor stack path - page 2 must come back
	// byte-identical, proving the cursor round-tripped through the browser
	clickLinkText(t, bctx, "prev")
	waitJS(t, bctx, fmt.Sprintf("%s===%q", firstRowExpr, page2), 15*time.Second, "prev restoring page 2")
}

// TestE2EWatchMode proves live tailing in a real browser: an empty watch
// search transitions to "watching", then a row inserted afterwards appears
// in the DOM without any reload.
func TestE2EWatchMode(t *testing.T) {
	requireE2E(t)

	srv := serveMux(t)
	bctx, bcancel := newBrowser(t)
	defer bcancel()

	q := url.QueryEscape("watchme.e2e.example")
	navigate(t, bctx, srv.URL+"/search?q="+q+"&watch=1")
	waitJS(t, bctx, `(document.getElementById('st')||{textContent:''}).textContent.includes('watching')`, 15*time.Second, "watch status")

	// now the cert arrives live
	ctx := context.Background()
	err := insertFixtures(ctx, []fixtureRow{{
		Idx: 7001, Domain: "watchme.e2e.example", Hostnames: []string{"watchme.e2e.example"},
		CN: "watchme.e2e.example", O: "E2E Corp", Issuer: "E2E Watch CA",
		FP: fp20(0x70), Serial: "E2E02", NotBefore: 1700000000, NotAfter: 1800000000,
		// watch watermarks by insertion-time freshness - the row must arrive
		// with a live timestamp like production ingest does
		Timestamp: time.Now().UTC(),
		TLD:       "example", Root: "e2e.example",
	}})
	if err != nil {
		t.Fatalf("insert watch row: %v", err)
	}

	// watch polls server-side on an interval - generous bound, no reload
	waitJS(t, bctx, rowCountExpr+`>=1`, 30*time.Second, "watch row appearance")
	row := evalStr(t, bctx, firstRowExpr)
	if !strings.Contains(row, "cert/7001") {
		t.Errorf("watch row missing cert link: %.120q", row)
	}
}

// TestE2EThemePersistence exercises the no-flash theme script, manual toggle,
// computed stylesheet colors, and persistence across navigation.
func TestE2EThemePersistence(t *testing.T) {
	requireE2E(t)
	srv := serveMux(t)
	bctx, bcancel := newBrowser(t)
	defer bcancel()

	navigate(t, bctx, srv.URL+"/")
	waitJS(t, bctx, `document.readyState==='complete'`, 10*time.Second, "index load")
	beforeBG := evalStr(t, bctx, `getComputedStyle(document.body).backgroundColor`)
	beforeClass := evalStr(t, bctx, `document.documentElement.className`)
	after := evalStr(t, bctx, `(function(){document.querySelector('button[onclick="toggleCtTheme()"]').click();return document.documentElement.className+'|'+localStorage.getItem('ctsearch-theme')})()`)
	if !strings.Contains(after, "|") {
		t.Fatalf("theme toggle did not persist: %q", after)
	}
	parts := strings.Split(after, "|")
	if len(parts) != 2 || parts[0] == beforeClass {
		t.Fatalf("theme class did not change: before %q after %q", beforeClass, after)
	}
	afterBG := evalStr(t, bctx, `getComputedStyle(document.body).backgroundColor`)
	if afterBG == beforeBG {
		t.Fatalf("computed body background did not change: %q", beforeBG)
	}
	navigate(t, bctx, srv.URL+"/stats")
	waitJS(t, bctx, `document.readyState==='complete'`, 10*time.Second, "stats load")
	persistedClass := evalStr(t, bctx, `document.documentElement.className`)
	persistedLabel := evalStr(t, bctx, `document.querySelector('[data-theme-label]').textContent`)
	if persistedClass != parts[0] {
		t.Fatalf("theme class %q did not persist across navigation, got %q", parts[0], persistedClass)
	}
	wantLabel := "Light"
	if parts[0] == "dark" {
		wantLabel = "Dark"
	}
	if persistedLabel != wantLabel {
		t.Fatalf("theme label %q, want %q", persistedLabel, wantLabel)
	}
}
