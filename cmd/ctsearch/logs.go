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
	Operator string `json:"operator,omitempty"`
	URL      string `json:"url"`
	Position uint64 `json:"position"`
	TreeSize uint64 `json:"tree_size,omitempty"`
	Lag      int64  `json:"lag,omitempty"`
	Coverage string `json:"coverage,omitempty"`
	ProbeErr string `json:"probe_error,omitempty"`
	SthOK    bool   `json:"-"`
	NewGroup bool   `json:"-"`
	TrueCov  string `json:"true_coverage,omitempty"`
}

// operatorMap resolves log URLs to operator names using the Chrome CT log
// list - the same source certstream-server reconciles against. Fetched once
// per hour; failure leaves names empty (logs render ungrouped).
var opCache = struct {
	sync.Mutex
	at   time.Time
	ursl map[string]string
}{}

func operatorOf(logurl string) string {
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
		return ""
	}
	return m[logurl]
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
				URL string `json:"url"`
			} `json:"logs"`
			Tiled []struct {
				Mon string `json:"monitoring_url"`
			} `json:"tiled_logs"`
		} `json:"operators"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ll) != nil {
		return
	}
	m := map[string]string{}
	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			m[normLogURL(l.URL)] = op.Name
		}
		for _, t := range op.Tiled {
			m[normLogURL(t.Mon)] = op.Name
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

var sthCache = struct {
	sync.Mutex
	at      time.Time
	entries map[string]uint64 // url -> tree size
	errs    map[string]string
}{}

// fetchTreeSizes probes every log for its current tree size, caching the
// result set for 5 minutes. RFC6962 get-sth is tried first, then the
// static-CT checkpoint. Failures are per-log and never fatal to the page.
func fetchTreeSizes(urls []string) (map[string]uint64, map[string]string) {
	sthCache.Lock()
	if time.Since(sthCache.at) < 5*time.Minute && sthCache.entries != nil {
		e, errs := sthCache.entries, sthCache.errs
		sthCache.Unlock()
		return e, errs
	}
	sthCache.Unlock()

	sizes := map[string]uint64{}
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
			size, err := probeTreeSize(cl, u)
			mu.Lock()
			if err != nil {
				errs[u] = err.Error()
			} else {
				sizes[u] = size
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

func probeTreeSize(cl *http.Client, logurl string) (uint64, error) {
	// RFC6962: GET /ct/v1/get-sth -> {"tree_size":N,...}
	if n, err := fetchSTH(cl, "https://"+logurl+"/ct/v1/get-sth"); err == nil {
		return n, nil
	}
	// static-CT: GET /checkpoint -> origin\n<size>\n<hash>\n<sigs>
	if n, err := fetchCheckpoint(cl, "https://"+logurl+"/checkpoint"); err == nil {
		return n, nil
	}
	return 0, fmt.Errorf("no get-sth/checkpoint response")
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

var logsTpl = template.Must(template.New("logs").Parse(`<h4>ct log coverage</h4>
{{if .NoData}}<p class="err">no ct_index data at {{.Path}} - certstream-server not running here?</p>{{end}}
<div class="tw"><table>
<tr><th>operator</th><th>log</th><th>position</th><th>tree size</th><th>lag</th><th>monitor</th><th>true coverage</th></tr>
{{range .Entries}}<tr>
<td class="opcell">{{.Operator}}</td>
<td>{{.URL}}</td>
<td>{{.Position}}</td>
<td>{{if .SthOK}}{{.TreeSize}}{{else}}<span class="hint">{{if .ProbeErr}}probe failed{{else}}-{{end}}</span>{{end}}</td>
<td>{{if .SthOK}}{{if gt .Lag 1000000}}<b style="color:#c00">{{.Lag}}</b>{{else}}{{.Lag}}{{end}}{{else}}-{{end}}</td>
<td>{{if .SthOK}}{{.Coverage}}{{else}}-{{end}}</td>
<td>{{if .TrueCov}}{{.TrueCov}}{{else}}-{{end}}</td>
</tr>
{{end}}</table></div>
<p class="hint">positions from certstream-server's recovery file; tree sizes probed live
(get-sth/checkpoint, cached 5min). Sorted by lag descending - ingestion problems surface at top.
Page auto-refreshes every 60s.</p>
<meta http-equiv="refresh" content="60">`))

func logsHandler(w http.ResponseWriter, r *http.Request) {
	idx := readCTIndex(*flagCTIndex)
	type pageData struct {
		Entries []logEntry
		NoData  bool
		Path    string
	}
	var entries []logEntry
	var urls []string
	for u, pos := range idx {
		entries = append(entries, logEntry{Operator: operatorOf(u), URL: u, Position: pos})
		urls = append(urls, u)
	}
	sizes, errs := fetchTreeSizes(urls)
	crawl := crawlerCoverage(*flagCrawlState)
	for i := range entries {
		if ts, ok := sizes[entries[i].URL]; ok {
			entries[i].SthOK = true
			entries[i].TreeSize = ts
			entries[i].Lag = int64(ts) - int64(entries[i].Position)
			if entries[i].Lag < 0 {
				// tiled checkpoints trail tile publication: the monitor can be
				// ahead of the published tree size - that means caught up,
				// not negative progress
				entries[i].Lag = 0
			}
			if ts > 0 {
				entries[i].Coverage = strconv.FormatFloat(float64(entries[i].Position)/float64(ts)*100, 'f', 1, 64) + "%"
				// true coverage: crawler done-ranges plus the contiguous
				// monitor tail [position, tree). The tail never overlaps
				// crawler ranges ahead of position only where the monitor
				// already passed them - union estimate errs low, never high,
				// when capped at tree size.
				// exact union of crawler done-intervals with the monitor's
				// contiguous coverage [0, position), clamped to tree size.
				cov := coveredUnion(crawl[entries[i].URL], int64(entries[i].Position), int64(ts))
				entries[i].TrueCov = strconv.FormatFloat(float64(cov)/float64(ts)*100, 'f', 1, 64) + "%"
			}
		} else if e, ok := errs[entries[i].URL]; ok {
			entries[i].ProbeErr = e
		}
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Base: base})
	logsTpl.Execute(w, pageData{entries, len(idx) == 0, *flagCTIndex})
	io.WriteString(w, "</body></html>")
}
