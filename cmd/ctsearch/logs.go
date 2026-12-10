package main

// logs.go - /ct/logs per-log CT ingestion coverage page.
//
// Positions come from certstream-server's recovery file (ct_index.json, a
// flat {log-url: position} object written continuously by the ingest
// pipeline). Tree sizes are probed live: RFC6962 logs answer
// /ct/v1/get-sth, static-CT (tiled) logs answer /checkpoint - both are
// tried per log. Probing is concurrency-limited, timeboxed and cached, so
// the page stays cheap and a dead log never stalls rendering.

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type logEntry struct {
	Operator    string   `json:"operator,omitempty"`
	Desc        string   `json:"desc,omitempty"`
	URL         string   `json:"url"`
	Position    uint64   `json:"position"`
	TreeSize    uint64   `json:"tree_size,omitempty"`
	Lag         int64    `json:"lag,omitempty"`
	Coverage    string   `json:"coverage,omitempty"`
	CoveragePct *float64 `json:"coverage_pct,omitempty"`
	ProbeErr    string   `json:"probe_error,omitempty"`
	SthOK       bool     `json:"-"`
	Status      string   `json:"status,omitempty"`
	StatusCls   string   `json:"-"`
	Synced      string   `json:"synced,omitempty"`
	SyncedCls   string   `json:"-"`
	Proto       string   `json:"proto,omitempty"`
	NewGroup    bool     `json:"-"`
	TrueCov     string   `json:"true_coverage,omitempty"`
	TrueCovPct  *float64 `json:"true_coverage_pct,omitempty"`
}

// operatorMap resolves log URLs to operator names using the Chrome CT log
// list - the same source certstream-server reconciles against. Fetched once
// per hour; failure leaves names empty (logs render ungrouped).
type logMeta struct{ op, desc string }

var opCache = struct {
	sync.Mutex
	at   time.Time
	ursl map[string]logMeta
}{}

func metaOf(logurl string) logMeta {
	opCache.Lock()
	fresh := time.Since(opCache.at) < time.Hour && opCache.ursl != nil
	m := opCache.ursl
	opCache.Unlock()
	if fresh {
		return m[logurl]
	}
	go refreshOperators()
	opCache.Lock()
	m = opCache.ursl
	opCache.Unlock()
	if m == nil {
		return logMeta{}
	}
	return m[logurl]
}

func operatorOf(logurl string) string { return metaOf(logurl).op }

// stripOpPrefix removes the operator name from the front of a log
// description - the operator column already carries it. descriptions look
// like "DigiCert 'Wyvern 2026h2' Log" or "Cloudflare Nimbus2027"; anything
// that does not start with the operator is returned unchanged, as is a
// description that would become empty.
func stripOpPrefix(desc, op string) string {
	if desc == "" || op == "" {
		return desc
	}
	rest := strings.TrimPrefix(desc, op)
	if rest == desc {
		// case-insensitive retry
		if len(desc) >= len(op) && strings.EqualFold(desc[:len(op)], op) {
			rest = desc[len(op):]
		} else {
			return desc
		}
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return desc
	}
	return rest
}

func refreshOperators() {
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Get("https://www.gstatic.com/ct/log_list/v3/log_list.json")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var ll struct {
		Operators []struct {
			Name string `json:"name"`
			Logs []struct {
				URL  string `json:"url"`
				Desc string `json:"description"`
			} `json:"logs"`
			Tiled []struct {
				Mon  string `json:"monitoring_url"`
				Desc string `json:"description"`
			} `json:"tiled_logs"`
		} `json:"operators"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ll) != nil {
		return
	}
	m := map[string]logMeta{}
	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			m[normLogURL(l.URL)] = logMeta{op.Name, l.Desc}
		}
		for _, t := range op.Tiled {
			m[normLogURL(t.Mon)] = logMeta{op.Name, t.Desc}
		}
	}
	opCache.Lock()
	opCache.at = time.Now()
	opCache.ursl = m
	opCache.Unlock()
}

func normLogURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "http://")
	return strings.TrimSuffix(u, "/")
}

type sthInfo struct {
	size  uint64
	proto string
}

var sthCache = struct {
	sync.Mutex
	at      time.Time
	entries map[string]sthInfo // url -> tree size + answering protocol
	errs    map[string]string
}{}

// fetchTreeSizes probes every log for its current tree size, caching the
// result set for 5 minutes. RFC6962 get-sth is tried first, then the
// static-CT checkpoint. Failures are per-log and never fatal to the page.
func fetchTreeSizes(urls []string) (map[string]sthInfo, map[string]string) {
	sthCache.Lock()
	if time.Since(sthCache.at) < 5*time.Minute && sthCache.entries != nil {
		e, errs := sthCache.entries, sthCache.errs
		sthCache.Unlock()
		return e, errs
	}
	sthCache.Unlock()

	sizes := map[string]sthInfo{}
	errs := map[string]string{}
	sem := make(chan struct{}, 8)
	var mu sync.Mutex
	var wg sync.WaitGroup
	cl := &http.Client{Timeout: 5 * time.Second}
	for _, u := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			size, proto, err := probeTreeSize(cl, u)
			mu.Lock()
			if err != nil {
				errs[u] = err.Error()
			} else {
				sizes[u] = sthInfo{size, proto}
			}
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	sthCache.Lock()
	sthCache.at = time.Now()
	sthCache.entries = sizes
	sthCache.errs = errs
	sthCache.Unlock()
	return sizes, errs
}

func probeTreeSize(cl *http.Client, logurl string) (uint64, string, error) {
	// RFC6962: GET /ct/v1/get-sth -> {"tree_size":N,...}
	if n, err := fetchSTH(cl, "https://"+logurl+"/ct/v1/get-sth"); err == nil {
		return n, "rfc6962", nil
	}
	// static-CT: GET /checkpoint -> origin\n<size>\n<hash>\n<sigs>
	if n, err := fetchCheckpoint(cl, "https://"+logurl+"/checkpoint"); err == nil {
		return n, "static-ct", nil
	}
	return 0, "", fmt.Errorf("no get-sth/checkpoint response")
}

func fetchSTH(cl *http.Client, u string) (uint64, error) {
	req, err := http.NewRequestWithContext(context.Background(), "GET", u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("http %d", resp.StatusCode)
	}
	var sth struct {
		TreeSize uint64 `json:"tree_size"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&sth); err != nil {
		return 0, err
	}
	return sth.TreeSize, nil
}

func fetchCheckpoint(cl *http.Client, u string) (uint64, error) {
	req, err := http.NewRequestWithContext(context.Background(), "GET", u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return 0, err
	}
	lines := strings.SplitN(string(b), "\n", 4)
	if len(lines) < 2 {
		return 0, fmt.Errorf("malformed checkpoint")
	}
	return strconv.ParseUint(strings.TrimSpace(lines[1]), 10, 64)
}

// readCTIndex loads the certstream recovery file. A missing or unreadable
// file is not an error for the page - it just renders empty.
func readCTIndex(path string) map[string]uint64 {
	b, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil
	}
	var m map[string]uint64
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

// crawlerState mirrors certcrawler's state-file format (done = merged
// [start,end) intervals of fetched entries).
type crawlerState struct {
	Log  string `json:"log"`
	Done []struct {
		Start int64 `json:"start"`
		End   int64 `json:"end"`
	} `json:"done"`
	EntryType string `json:"entry_type"`
}

// crawlerCoverage reads every *.state file in dir and unions the done
// intervals per log. Multiple crawlers (x509/precert, sequential shards)
// targeting the same log union together - matching certcrawler's own
// interval semantics. Unreadable/missing files are ignored.
func crawlerCoverage(dir string) map[string][][2]int64 {
	out := map[string][][2]int64{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	type iv struct{ a, b int64 }
	perLog := map[string][]iv{}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".state") {
			continue
		}
		b, err := os.ReadFile(dir + "/" + e.Name())
		if err != nil {
			continue
		}
		var st crawlerState
		if json.Unmarshal(b, &st) != nil || st.Log == "" {
			continue
		}
		for _, pair := range st.Done {
			if pair.End > pair.Start {
				perLog[normLogURL(st.Log)] = append(perLog[normLogURL(st.Log)], iv{pair.Start, pair.End})
			}
		}
	}
	// merge overlapping/adjacent intervals per log, keep the intervals
	for lg, ivs := range perLog {
		sort.Slice(ivs, func(i, j int) bool { return ivs[i].a < ivs[j].a })
		var merged [][2]int64
		for _, v := range ivs {
			if len(merged) > 0 && v.a <= merged[len(merged)-1][1] {
				if v.b > merged[len(merged)-1][1] {
					merged[len(merged)-1][1] = v.b
				}
			} else {
				merged = append(merged, [2]int64{v.a, v.b})
			}
		}
		out[lg] = merged
	}
	return out
}

// coveredUnion unions intervals with [0, position) and returns the total
// covered count clamped to [0, tree].
func coveredUnion(ivs [][2]int64, position, tree int64) int64 {
	all := append(append([][2]int64{}, ivs...), [2]int64{0, position})
	sort.Slice(all, func(i, j int) bool { return all[i][0] < all[j][0] })
	var covered, curB int64
	for _, v := range all {
		a, b := v[0], v[1]
		if b > tree {
			b = tree
		}
		if a >= tree || b <= a {
			continue
		}
		if a > curB {
			covered += b - a
			curB = b
		} else if b > curB {
			covered += b - curB
			curB = b
		}
	}
	return covered
}

func statusTitle(s string) string {
	switch s {
	case "up":
		return "log endpoint probe succeeded (get-sth/checkpoint answered)"
	case "down":
		return "log endpoint probe failed - log unreachable or not answering get-sth/checkpoint"
	}
	return "probe result unknown"
}

func syncedTitle(s string) string {
	switch s {
	case "live":
		return "ingestion active: monitor position advanced within the last 3 minutes"
	case "synced":
		return "fully caught up to the published tree - nothing left to ingest; idling between publications is normal"
	case "slow":
		return "position has not advanced for 3-15 minutes - possibly stalled ingestion"
	case "stalled":
		return "position has not advanced for over 15 minutes while entries are missing - ingestion stuck"
	}
	return "no movement history yet - tracker warms up after service start"
}

var logsTpl = template.Must(template.New("logs").Funcs(template.FuncMap{
	"cssPct": cssPct, "df": derefFloat, "pctNum": pctNum, "coverageClass": coverageClass, "human": compactUint, "human64": compactInt64,
	"statusTitle": statusTitle, "syncedTitle": syncedTitle,
}).Parse(`<section class="space-y-5" aria-labelledby="logs-title">
<div>
<div class="text-sm font-extrabold uppercase tracking-[0.14em] text-blue-700 dark:text-blue-300">Ingestion monitor</div>
<h1 id="logs-title" class="mt-1 text-3xl font-black tracking-tight text-slate-950 dark:text-white">CT log coverage</h1>
<p class="mt-2 max-w-3xl text-base leading-7 text-slate-600 dark:text-slate-300">Positions from certstream-server's recovery file; tree sizes probed live and cached for five minutes.</p>
</div>
{{if .NoData}}<p class="err ui-card p-4">no ct_index data at {{.Path}} - certstream-server not running here?</p>{{end}}
<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
<div class="ui-card p-4"><div class="text-sm font-bold ui-muted">monitored logs</div><div class="mt-2 text-2xl font-black">{{.Total}}</div></div>
<div class="ui-card p-4"><div class="text-sm font-bold ui-muted">within lag threshold</div><div class="mt-2 text-2xl font-black text-emerald-700 dark:text-emerald-300">{{.WithinThreshold}}</div><div class="mt-1 text-sm ui-muted">probe succeeded; monitor lag at most 1M entries</div></div>
<div class="ui-card p-4"><div class="text-sm font-bold ui-muted">lagging</div><div class="mt-2 text-2xl font-black text-red-700 dark:text-red-300">{{.Lagging}}</div><div class="mt-1 text-sm ui-muted">lag above 1M entries</div></div>
<div class="ui-card p-4"><div class="text-sm font-bold ui-muted">probe failed</div><div class="mt-2 text-2xl font-black text-amber-700 dark:text-amber-300">{{.ProbeFailed}}</div><div class="mt-1 text-sm ui-muted">tree size unavailable</div></div>
</div>
<section class="ui-card overflow-hidden" aria-label="per-log coverage table">
<div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
<div><h2 class="text-xl font-black tracking-tight">Per-log positions</h2><p class="mt-1 text-sm ui-muted">Sorted by operator, worst lag first inside each operator. Auto-refresh every 60s.</p></div>
<span class="rounded-full bg-slate-100 px-3 py-1 text-sm font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">tree probes cached 5 min</span>
</div>
<div class="tw overflow-x-auto"><table class="ui-table">
<thead><tr><th class="ui-th px-5" data-sort="asc">operator</th><th class="ui-th" data-sort="asc">log</th><th class="ui-th text-right" data-sort="desc">tree size</th><th class="ui-th" data-sort="asc" data-default>coverage</th><th class="ui-th" data-sort="asc">status</th><th class="ui-th" data-sort="asc">synced</th><th class="ui-th" data-sort="asc">protocol</th></tr></thead>
<tbody>
{{range .Entries}}<tr class="ui-row">
<td class="ui-td opcell px-5">{{if .Operator}}{{.Operator}}{{else}}<span class="ui-muted">ungrouped</span>{{end}}</td>
<td class="ui-td break-all"><span title="{{.URL}}">{{if .Desc}}{{.Desc}}{{else}}<span class="font-mono">{{.URL}}</span>{{end}}</span></td>
<td class="ui-td text-right font-mono"{{if .SthOK}} data-v="{{.TreeSize}}"{{end}}>{{if .SthOK}}<span title="{{.TreeSize}}">{{human .TreeSize}}</span>{{else}}<span class="ui-muted">{{if .ProbeErr}}probe failed{{else}}-{{end}}</span>{{end}}</td>
<td class="ui-td"{{if .TrueCovPct}} data-v="{{pctNum (df .TrueCovPct)}}"{{end}}>{{if .TrueCovPct}}<div class="flex min-w-28 items-center gap-2" title="lag {{human64 .Lag}} entries" role="progressbar" aria-label="coverage for {{.URL}}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{pctNum (df .TrueCovPct)}}"><div class="ui-track flex-1"><div class="h-2.5 rounded-full {{coverageClass (df .TrueCovPct)}}" style="width:{{cssPct (df .TrueCovPct)}}"></div></div><span class="w-14 text-right text-sm font-black">{{.TrueCov}}</span></div>{{else}}<span class="ui-muted">-</span>{{end}}</td>
<td class="ui-td whitespace-nowrap"><span class="font-black {{.StatusCls}}" title="{{statusTitle .Status}}">{{if .Status}}{{.Status}}{{else}}-{{end}}</span></td>
<td class="ui-td whitespace-nowrap"><span class="font-black {{.SyncedCls}}" title="{{syncedTitle .Synced}}">{{if .Synced}}{{.Synced}}{{else}}-{{end}}</span></td>
<td class="ui-td whitespace-nowrap"><span class="font-mono text-sm ui-muted">{{if .Proto}}{{.Proto}}{{else}}-{{end}}</span></td>
</tr>
{{end}}</tbody></table></div>
</section>
<div class="ui-card p-4"><p class="ui-hint">positions come from certstream-server's recovery file; tree sizes are probed live (get-sth/checkpoint, cached 5min). Coverage unions the contiguous monitor tail with crawler done-ranges; tree sizes are abbreviated (hover for exact values). Within-threshold does not imply complete crawler coverage. Ingestion problems surface at the top of each operator group.</p></div>
<meta http-equiv="refresh" content="60">
</section>`))

// posTracker remembers when each log's monitor position last advanced.
// ctsearch reads ct_index.json fresh per request, so only this in-memory
// history can tell a progressing log from a stuck one. Positions advance
// whenever the log publishes entries and the monitor consumes them; a log
// fully caught up (lag 0) legitimately idles between publications, which
// the status logic accounts for.
var posTracker = struct {
	sync.Mutex
	m map[string]struct {
		pos     uint64
		changed time.Time
	}
}{m: map[string]struct {
	pos     uint64
	changed time.Time
}{}}

// ingestStatus classifies per-log ingestion liveness. lag==0 means caught
// up to the published tree - nothing to ingest, so no movement is fine.
// Otherwise a position that stopped advancing for minutes means the
// pipeline for that log is stuck (dead log endpoint, ws drop, backpressure).
func ingestStatus(logurl string, pos uint64, sthOK bool, lag int64) (string, string) {
	if !sthOK {
		return "-", "ui-muted"
	}
	posTracker.Lock()
	t, seen := posTracker.m[logurl]
	now := time.Now()
	if !seen || t.pos != pos {
		t = struct {
			pos     uint64
			changed time.Time
		}{pos, now}
		posTracker.m[logurl] = t
	}
	age := now.Sub(t.changed)
	posTracker.Unlock()
	if lag == 0 {
		return "synced", "text-emerald-700 dark:text-emerald-300"
	}
	switch {
	case age < 3*time.Minute:
		return "live", "text-emerald-700 dark:text-emerald-300"
	case age < 15*time.Minute:
		return "slow", "text-amber-700 dark:text-amber-300"
	default:
		return "stalled", "text-red-700 dark:text-red-300"
	}
}

func logsHandler(w http.ResponseWriter, r *http.Request) {
	idx := readCTIndex(*flagCTIndex)
	type pageData struct {
		Entries         []logEntry
		NoData          bool
		Path            string
		Total           int
		WithinThreshold int
		Lagging         int
		ProbeFailed     int
	}
	var entries []logEntry
	var urls []string
	for u, pos := range idx {
		meta := metaOf(u)
		entries = append(entries, logEntry{Operator: meta.op, Desc: stripOpPrefix(meta.desc, meta.op), URL: u, Position: pos})
		urls = append(urls, u)
	}
	sizes, errs := fetchTreeSizes(urls)
	crawl := crawlerCoverage(*flagCrawlState)
	for i := range entries {
		if ts, ok := sizes[entries[i].URL]; ok {
			entries[i].SthOK = true
			entries[i].TreeSize = ts.size
			entries[i].Proto = ts.proto
			entries[i].Lag = int64(ts.size) - int64(entries[i].Position)
			if entries[i].Lag < 0 {
				// tiled checkpoints trail tile publication: the monitor can be
				// ahead of the published tree size - that means caught up,
				// not negative progress
				entries[i].Lag = 0
			}
			if ts.size > 0 {
				coverage := float64(entries[i].Position) / float64(ts.size) * 100
				entries[i].CoveragePct = floatPtr(coverage)
				entries[i].Coverage = strconv.FormatFloat(coverage, 'f', 1, 64) + "%"
				// true coverage: crawler done-ranges plus the contiguous
				// monitor tail [position, tree). The tail never overlaps
				// crawler ranges ahead of position only where the monitor
				// already passed them - union estimate errs low, never high,
				// when capped at tree size.
				// exact union of crawler done-intervals with the monitor's
				// contiguous coverage [0, position), clamped to tree size.
				cov := coveredUnion(crawl[entries[i].URL], int64(entries[i].Position), int64(ts.size))
				truePct := float64(cov) / float64(ts.size) * 100
				entries[i].TrueCovPct = floatPtr(truePct)
				entries[i].TrueCov = strconv.FormatFloat(truePct, 'f', 1, 64) + "%"
			}
		} else if e, ok := errs[entries[i].URL]; ok {
			entries[i].ProbeErr = e
		}
		if entries[i].SthOK {
			entries[i].Status, entries[i].StatusCls = "up", "text-emerald-700 dark:text-emerald-300"
		} else {
			entries[i].Status, entries[i].StatusCls = "down", "text-red-700 dark:text-red-300"
		}
		entries[i].Synced, entries[i].SyncedCls = ingestStatus(entries[i].URL, entries[i].Position, entries[i].SthOK, entries[i].Lag)
	}
	sort.Slice(entries, func(i, j int) bool {
		// group by operator; worst lag first inside each group
		if entries[i].Operator != entries[j].Operator {
			return entries[i].Operator < entries[j].Operator
		}
		if entries[i].SthOK != entries[j].SthOK {
			return entries[i].SthOK
		}
		if entries[i].Lag != entries[j].Lag {
			return entries[i].Lag > entries[j].Lag
		}
		return entries[i].URL < entries[j].URL
	})

	for i := range entries {
		if i == 0 || entries[i].Operator != entries[i-1].Operator {
			entries[i].NewGroup = true
		}
	}
	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(entries)
		return
	}
	summary := pageData{Entries: entries, NoData: len(idx) == 0, Path: *flagCTIndex, Total: len(entries)}
	for _, e := range entries {
		switch {
		case !e.SthOK:
			summary.ProbeFailed++
		case e.Lag > 1000000:
			summary.Lagging++
		default:
			summary.WithinThreshold++
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Base: base, Compact: true, Active: "logs"})
	logsTpl.Execute(w, summary)
	io.WriteString(w, pageClose)
}
