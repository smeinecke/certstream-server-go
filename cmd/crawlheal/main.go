// crawlheal - CT log backfill auto-healer.
//
// Reconciliation loop: reads ctsearch's /ct/logs?output=json (which already
// unions monitor positions, probed tree sizes and crawler state-file
// intervals into a per-log true-coverage number) and launches bounded
// certcrawler backfill jobs through the certcrawler@.service systemd
// template for logs that are materially behind. Supervises running crawls
// for stalls, relaunches finished ones when trees outgrow them, and keeps
// concurrency within a budget so backfill never starves live ingestion.
//
// Decision inputs are deliberately ctsearch's own numbers - no duplicated
// coverage math here. If ctsearch is wrong, both the dashboard and the
// healer are wrong in the same direction, which is the right failure mode.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var (
	flagCtsearch   = flag.String("ctsearch", "http://127.0.0.1:8088/ct/logs?output=json", "ctsearch logs-json endpoint")
	flagConfig     = flag.String("config", "/etc/crawlheal.json", "optional per-log profile overrides")
	flagStateDir   = flag.String("state-dir", "/root/crawlstates", "certcrawler state-file directory")
	flagJobsDir    = flag.String("jobs-dir", "/etc/crawlerjobs", "certcrawler@ env-file directory")
	flagInterval   = flag.Duration("interval", 5*time.Minute, "reconciliation interval")
	flagMissingMin = flag.Int64("missing-min", 20000000, "minimum missing entries before a backfill is considered")
	flagMaxCrawl   = flag.Int("max-crawls", 2, "max concurrent crawl units")
	flagStall      = flag.Duration("stall-after", 30*time.Minute, "restart crawls whose state file stops growing this long")
	flagDryRun     = flag.Bool("dry-run", false, "log decisions without starting/stopping units")
)

// logEntry mirrors the relevant subset of ctsearch's /ct/logs json row.
type logEntry struct {
	URL      string   `json:"url"`
	Position uint64   `json:"position"`
	TreeSize uint64   `json:"tree_size"`
	Coverage *float64 `json:"true_coverage_pct"`
	ProbeErr string   `json:"probe_error,omitempty"`
	Proto    string   `json:"proto,omitempty"`
	Status   string   `json:"status,omitempty"`
}

// overrides: optional per-host-glob tuning.
type config struct {
	MissingMin *int64        `json:"missing_min,omitempty"`
	MaxCrawls  *int          `json:"max_crawls,omitempty"`
	Profiles   []profileRule `json:"profiles,omitempty"`
}

type profileRule struct {
	HostGlob    string `json:"host_glob"`
	Concurrency int    `json:"concurrency,omitempty"`
	ExtraArgs   string `json:"extra_args,omitempty"` // e.g. "-dial-ips 1.2.3.4,5.6.7.8" or "-v4"
}

func loadConfig() config {
	var c config
	b, err := os.ReadFile(*flagConfig)
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

func fetchEntries(cl *http.Client) ([]logEntry, error) {
	resp, err := cl.Get(*flagCtsearch)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []logEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// covered est: true coverage pct applied to tree size. ctsearch computes
// the union exactly; here we only need the missing count for ranking.
func missing(e logEntry) int64 {
	if e.TreeSize == 0 || e.Coverage == nil {
		return 0
	}
	cov := float64(e.TreeSize) * (*e.Coverage / 100)
	m := int64(e.TreeSize) - int64(cov)
	if m < 0 {
		return 0
	}
	return m
}

// unitName sanitizes a log url into a unique certcrawler@ instance name.
// The full url path is squashed in - google hosts dozens of distinct logs
// under one hostname (ct.googleapis.com/logs/us1/argon2027h1, ...h2, eu1/...),
// so a host-only name would collide catastrophically (shared state files).
func unitName(logurl string) string {
	u := strings.TrimPrefix(logurl, "https://")
	u = strings.TrimPrefix(u, "http://")
	u = strings.TrimSuffix(u, "/")
	var b strings.Builder
	for _, r := range u {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

func normURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "http://")
	return strings.TrimSuffix(u, "/")
}

// scanJobs maps normalized log url -> unit instance name for every env file
// in the jobs dir. The env files are the source of truth for which unit
// crawls which log - including manually created jobs whose names predate
// the hashing scheme (argon2027h1, hetu2027, ...), which is why discovery
// goes through the files rather than name reconstruction.
func scanJobs() map[string]string {
	out := map[string]string{}
	ents, err := os.ReadDir(*flagJobsDir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".env") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(*flagJobsDir, e.Name()))
		if err != nil {
			continue
		}
		f := strings.Fields(string(b))
		for i, tok := range f {
			if tok == "-log" && i+1 < len(f) {
				out[normURL(f[i+1])] = strings.TrimSuffix(e.Name(), ".env")
				break
			}
		}
	}
	return out
}

func unitActive(name string) bool {
	cmd := exec.Command("systemctl", "is-active", "--quiet", "certcrawler@"+name)
	return cmd.Run() == nil
}

func unitEnabledStateFile(name string) string {
	return filepath.Join(*flagStateDir, name+".state")
}

func startUnit(name string) error {
	if *flagDryRun {
		log.Printf("dry-run: would start certcrawler@%s", name)
		return nil
	}
	return exec.Command("systemctl", "start", "certcrawler@"+name).Run()
}

func restartUnit(name string) error {
	if *flagDryRun {
		log.Printf("dry-run: would restart certcrawler@%s", name)
		return nil
	}
	return exec.Command("systemctl", "restart", "certcrawler@"+name).Run()
}

// ensureJobFile writes the per-log env file if missing. Existing files
// (manually tuned) are never overwritten - operators own them once present.
func ensureJobFile(e logEntry, cfg config) error {
	name := unitName(e.URL)
	path := filepath.Join(*flagJobsDir, name+".env")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	concurrency := 8
	extra := ""
	url := "https://" + strings.TrimPrefix(strings.TrimPrefix(e.URL, "https://"), "http://")
	if e.Proto == "static-ct" {
		extra += " -tiled"
	}
	if strings.Contains(e.URL, "trustasia.com") {
		if b, err := os.ReadFile("/root/ta_edges.txt"); err == nil {
			edges := strings.TrimSpace(string(b))
			if edges != "" {
				extra += " -dial-ips " + edges
			}
		}
	}
	if strings.Contains(e.URL, "storage.googleapis.com") {
		extra += " -v4"
	}
	host := strings.SplitN(strings.TrimPrefix(e.URL, "https://"), "/", 2)[0]
	for _, p := range cfg.Profiles {
		if ok, _ := filepath.Match(p.HostGlob, host); ok {
			if p.Concurrency > 0 {
				concurrency = p.Concurrency
			}
			extra += " " + p.ExtraArgs
		}
	}
	// -start at the monitor position, not 0: everything below position is
	// contiguously covered by the live monitor already (dedup-proven);
	// re-fetching it wasted ~29 crawl-days on hetu2027.
	args := fmt.Sprintf("CRAWL_ARGS=-log %s -entry-type precert -concurrency %d -group-size 4096 -start %d -end -1%s\n",
		url, concurrency, e.Position, strings.TrimRight(extra, " "))
	if *flagDryRun {
		log.Printf("dry-run: would write %s: %s", path, strings.TrimSpace(args))
		return nil
	}
	if err := os.MkdirAll(*flagJobsDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(args), 0o644)
}

// stateMtime returns the crawler state file mtime for stall detection.
func stateMtime(name string) (time.Time, bool) {
	st, err := os.Stat(unitEnabledStateFile(name))
	if err != nil {
		return time.Time{}, false
	}
	return st.ModTime(), true
}

type healerState struct {
	// consecutive passes a log has qualified as needing backfill
	qualifying map[string]int
}

type statusRow struct {
	URL       string `json:"url"`
	Unit      string `json:"unit"`
	State     string `json:"state"` // running|starting|backing-off|healthy|probe-down|finished-pass
	Missing   int64  `json:"missing_entries,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

func writeStatus(rows []statusRow) {
	out := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"rows":         rows,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return
	}
	tmp := filepath.Join(*flagStateDir, ".healer_status.json.tmp")
	final := filepath.Join(*flagStateDir, "healer_status.json")
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, final)
	}
}

func pass(cl *http.Client, hs *healerState, cfg config) {
	entries, err := fetchEntries(cl)
	if err != nil {
		log.Printf("ctsearch fetch failed: %v - skipping pass", err)
		return
	}
	missingMin := *flagMissingMin
	if cfg.MissingMin != nil {
		missingMin = *cfg.MissingMin
	}
	maxCrawls := *flagMaxCrawl
	if cfg.MaxCrawls != nil {
		maxCrawls = *cfg.MaxCrawls
	}

	// inventory: job files map urls to unit names; probe those units
	jobs := scanJobs()
	unitOf := func(logurl string) string {
		if n, ok := jobs[normURL(logurl)]; ok {
			return n
		}
		return unitName(logurl) // not yet created - the name ensureJobFile will use
	}
	active := map[string]bool{}
	for _, e := range entries {
		if unitActive(unitOf(e.URL)) {
			active[unitOf(e.URL)] = true
		}
	}

	// stall supervision on running crawls: state file frozen means the
	// crawl is stuck in a way its own retry logic cannot escape
	for name := range active {
		mt, ok := stateMtime(name)
		if !ok {
			continue // no state yet - just started, give it time
		}
		if time.Since(mt) > *flagStall {
			log.Printf("certcrawler@%s state file unchanged for %v - restarting stuck crawl", name, time.Since(mt).Round(time.Minute))
			if err := restartUnit(name); err != nil {
				log.Printf("restart %s failed: %v", name, err)
			}
			// restart, not stop: systemctl stop never re-triggers
			// Restart=on-failure, so a stopped unit would stay dead until
			// hysteresis re-qualifies it (~40min). restart recovers now.
		}
	}

	// candidates: probe-ok logs missing more than the threshold
	type cand struct {
		e logEntry
		m int64
	}
	var cands []cand
	rows := []statusRow{}
	for _, e := range entries {
		name := unitOf(e.URL)
		m := missing(e)
		row := statusRow{URL: e.URL, Unit: name, Missing: m, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}
		switch {
		case e.ProbeErr != "" || e.TreeSize == 0:
			row.State = "probe-down"
			delete(hs.qualifying, e.URL)
		case active[name]:
			row.State = "running"
		case m >= missingMin:
			hs.qualifying[e.URL]++
			if hs.qualifying[e.URL] >= 2 {
				row.State = "backing-off" // may flip to starting below
			} else {
				row.State = fmt.Sprintf("qualifying-%d/2", hs.qualifying[e.URL])
			}
			cands = append(cands, cand{e, m})
		default:
			row.State = "healthy"
			delete(hs.qualifying, e.URL)
		}
		rows = append(rows, row)
	}

	// budget: worst-first by missing entries, launch only what the budget allows
	sort.Slice(cands, func(i, j int) bool { return cands[i].m > cands[j].m })
	running := 0
	for _, e := range entries {
		if active[unitOf(e.URL)] {
			running++
		}
	}
	for _, c := range cands {
		e := c.e
		name := unitOf(e.URL)
		if active[name] || hs.qualifying[e.URL] < 2 {
			continue
		}
		if running >= maxCrawls {
			log.Printf("budget exhausted (%d/%d): deferring %s (missing %d)", running, maxCrawls, name, c.m)
			continue
		}
		if err := ensureJobFile(e, cfg); err != nil {
			log.Printf("jobfile for %s: %v", name, err)
			continue
		}
		log.Printf("starting backfill certcrawler@%s (missing %d entries, coverage %.1f%%)", name, c.m, covVal(e))
		if err := startUnit(name); err != nil {
			log.Printf("start certcrawler@%s failed: %v", name, err)
			continue
		}
		delete(hs.qualifying, e.URL) // re-hysteresis after finish/crash
		running++
	}
	writeStatus(rows)
}

func covVal(e logEntry) float64 {
	if e.Coverage == nil {
		return 0
	}
	return *e.Coverage
}

func main() {
	flag.Parse()
	cl := &http.Client{Timeout: 60 * time.Second}
	hs := &healerState{qualifying: map[string]int{}}
	cfg := loadConfig()
	log.Printf("crawlheal starting: interval=%v missing-min=%d max-crawls=%d", *flagInterval, *flagMissingMin, *flagMaxCrawl)
	for {
		pass(cl, hs, cfg)
		time.Sleep(*flagInterval)
	}
}
