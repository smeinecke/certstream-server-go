package main

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type tableStorage struct {
	Name            string  `json:"name"`
	Rows            uint64  `json:"rows"`
	ActiveParts     uint64  `json:"active_parts"`
	BytesOnDisk     uint64  `json:"bytes_on_disk"`
	CompressedBytes uint64  `json:"data_compressed_bytes"`
	SharePct        float64 `json:"share_pct"`
}

type statsResponse struct {
	TotalCerts             uint64         `json:"total_certs"`
	StorageBytes           uint64         `json:"storage_bytes"`
	ActiveParts            uint64         `json:"active_parts"`
	MaxCertIndex           uint64         `json:"max_cert_index"`
	LastSeen               time.Time      `json:"last_seen"`
	IngestPerMin           float64        `json:"ingest_rows_per_min"`
	Ingest15m              *float64       `json:"ingest_rows_per_min_15m,omitempty"`
	Ingest1h               *float64       `json:"ingest_rows_per_min_1h,omitempty"`
	Ingest24h              *float64       `json:"ingest_rows_per_min_24h,omitempty"`
	IssuerDNs              uint64         `json:"issuer_dns"`
	IssuedLeafs            uint64         `json:"issued_leafs"`
	IssuerCover            float64        `json:"issuer_coverage"`
	TopIssuers             []caRow        `json:"top_issuers,omitempty"`
	TableStorage           []tableStorage `json:"table_storage"`
	TotalStorageBytes      *uint64        `json:"total_storage_bytes,omitempty"`
	MonitoredLogCount      *int           `json:"monitored_log_count,omitempty"`
	RecoveryFileAgeSeconds *int64         `json:"recovery_file_age_seconds,omitempty"`

	TableStorageOK bool    `json:"-"`
	IngestMax      float64 `json:"-"`
	MaxIssuerLeafs uint64  `json:"-"`
}

func storageTableNames() []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	add(flagTableOr())
	if *flagIdxTable != "" {
		add(*flagIdxTable)
	}
	if *flagDomTable != "" {
		add(*flagDomTable)
	}
	for _, name := range []string{"issuer_stats", "issuers", "dom_stats", "dom_stats_meta", "dom_stats_bf_log"} {
		add(name)
	}
	return out
}

func queryTableStorage(qctx context.Context) ([]tableStorage, uint64, error) {
	names := storageTableNames()
	args := append([]any{flagDBOr()}, toAnys(names)...)
	rows, err := chConn.Query(qctx, `SELECT `+"`table`"+`, sum(rows), count(), sum(bytes_on_disk), sum(data_compressed_bytes)
		FROM system.parts
		WHERE database = ? AND active AND `+"`table`"+` IN (`+phAny(len(names))+`)
		GROUP BY `+"`table`"+`
		ORDER BY sum(bytes_on_disk) DESC`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]tableStorage, 0, len(names))
	var total uint64
	for rows.Next() {
		var ts tableStorage
		if err := rows.Scan(&ts.Name, &ts.Rows, &ts.ActiveParts, &ts.BytesOnDisk, &ts.CompressedBytes); err != nil {
			return nil, 0, err
		}
		total += ts.BytesOnDisk
		out = append(out, ts)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for i := range out {
		if total > 0 {
			out[i].SharePct = float64(out[i].BytesOnDisk) / float64(total) * 100
		}
	}
	return out, total, nil
}

func recoverySnapshot(path string) (*int, *int64) {
	path = strings.TrimSpace(path)
	var count *int
	var age *int64
	if b, err := os.ReadFile(path); err == nil {
		var positions map[string]uint64
		if json.Unmarshal(b, &positions) == nil && positions != nil {
			n := len(positions)
			count = &n
		}
	}
	if st, err := os.Stat(path); err == nil {
		sec := int64(time.Since(st.ModTime()).Seconds())
		if sec < 0 {
			sec = 0
		}
		age = &sec
	}
	return count, age
}

var statsTpl = template.Must(template.New("stats").Funcs(template.FuncMap{
	"compact": compactUint, "comma": commaUint, "human": compactUint, "fmtbytes": formatBytes,
	"rate": formatRate, "pct": formatPct, "cssPct": cssPct,
	"df": derefFloat, "du": derefUint, "di": derefInt, "di64": derefInt64,
	"relPct": relPct, "ratioPct": ratioPct,
	"issuerCN": issuerCN, "qhref": qhref, "age": formatAge,
}).Parse(`<section class="space-y-5" aria-labelledby="stats-title">
<div>
<h1 id="stats-title" class="text-2xl font-semibold tracking-tight text-slate-950 dark:text-white">Operations dashboard</h1>
<p class="mt-1 max-w-3xl text-sm leading-6 text-slate-600 dark:text-slate-300">Dataset metadata and ingest coverage from bounded metadata queries - no certificate-table scans beyond the legacy count and maximum-index lookup.</p>
</div>

<section class="ui-card" aria-label="dataset overview">
<dl class="divide-y divide-slate-100 dark:divide-slate-800">
<div class="px-4 py-3 sm:flex sm:gap-4">
<dt class="text-sm font-medium ui-muted sm:w-40 sm:shrink-0">Certificate rows</dt>
<dd class="mt-1 min-w-0 flex-1 sm:mt-0">
<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1"><span class="text-lg font-semibold">{{compact .TotalCerts}}</span><span class="text-sm ui-muted">{{comma .TotalCerts}} rows</span></div>
<div class="mt-1 text-sm ui-muted">{{if .MaxCertIndex}}max cert_index <a class="ui-link font-mono" href="cert/{{.MaxCertIndex}}">{{.MaxCertIndex}}</a>{{else}}max cert_index unavailable{{end}}</div>
</dd>
</div>
<div class="px-4 py-3 sm:flex sm:gap-4">
<dt class="text-sm font-medium ui-muted sm:w-40 sm:shrink-0">ctsearch table storage</dt>
<dd class="mt-1 min-w-0 flex-1 sm:mt-0">
<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">{{if .TotalStorageBytes}}<span class="text-lg font-semibold">{{fmtbytes (du .TotalStorageBytes)}}</span>{{else}}<span class="text-lg font-semibold">unavailable</span>{{end}}<span class="text-sm ui-muted">main table {{fmtbytes .StorageBytes}} in {{.ActiveParts}} active parts</span></div>
<div class="mt-1 text-sm ui-muted">{{if .LastSeen.IsZero}}last seen unavailable{{else}}last seen <span class="font-mono">{{.LastSeen.Format "2006-01-02 15:04:05 UTC"}}</span>{{end}}</div>
</dd>
</div>
<div class="px-4 py-3 sm:flex sm:gap-4">
<dt class="text-sm font-medium ui-muted sm:w-40 sm:shrink-0">Estimated ingest</dt>
<dd class="mt-1 min-w-0 flex-1 sm:mt-0">
<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">{{if .Ingest15m}}<span class="text-lg font-semibold">{{rate (df .Ingest15m)}}</span>{{else}}<span class="text-lg font-semibold">unavailable</span>{{end}}<span class="text-sm ui-muted">15-minute rows/min estimate</span></div>
</dd>
</div>
<div class="px-4 py-3 sm:flex sm:gap-4">
<dt class="text-sm font-medium ui-muted sm:w-40 sm:shrink-0">Issuer attribution</dt>
<dd class="mt-1 min-w-0 flex-1 sm:mt-0">
<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1"><span class="text-lg font-semibold" title="{{comma .IssuedLeafs}}">{{human .IssuedLeafs}}</span><span class="text-sm ui-muted">leafs across {{comma .IssuerDNs}} issuer DNs</span></div>
<div class="mt-1 text-sm ui-muted">coverage ratio <span class="font-mono">{{pct .IssuerCover}}</span></div>
</dd>
</div>
</dl>
</section>

<div class="grid items-start gap-3 xl:grid-cols-5">
<div class="ui-card p-4 xl:col-span-3">
<div class="flex flex-wrap items-start justify-between gap-3">
<div><h2 class="text-lg font-semibold">Ingestion rate estimate</h2><p class="mt-1 text-sm ui-muted">Rows in small recently modified active parts - heuristic, not exact insert accounting.</p></div>
<span class="ui-badge">part metadata</span>
</div>
<div class="mt-5 space-y-3">
<div class="flex items-center gap-3"><span class="w-20 shrink-0 text-sm font-medium ui-muted">15 min</span><div class="ui-track flex-1"><div class="h-2 rounded-sm bg-blue-600" style="width:{{if .Ingest15m}}{{cssPct (ratioPct (df .Ingest15m) .IngestMax)}}{{else}}0%{{end}}"></div></div><span class="w-24 text-right font-mono text-sm font-medium">{{if .Ingest15m}}{{rate (df .Ingest15m)}}{{else}}unavailable{{end}}</span></div>
<div class="flex items-center gap-3"><span class="w-20 shrink-0 text-sm font-medium ui-muted">1 hour</span><div class="ui-track flex-1"><div class="h-2 rounded-sm bg-blue-600" style="width:{{if .Ingest1h}}{{cssPct (ratioPct (df .Ingest1h) .IngestMax)}}{{else}}0%{{end}}"></div></div><span class="w-24 text-right font-mono text-sm font-medium">{{if .Ingest1h}}{{rate (df .Ingest1h)}}{{else}}unavailable{{end}}</span></div>
<div class="flex items-center gap-3"><span class="w-20 shrink-0 text-sm font-medium ui-muted">24 hour</span><div class="ui-track flex-1"><div class="h-2 rounded-sm bg-blue-600" style="width:{{if .Ingest24h}}{{cssPct (ratioPct (df .Ingest24h) .IngestMax)}}{{else}}0%{{end}}"></div></div><span class="w-24 text-right font-mono text-sm font-medium">{{if .Ingest24h}}{{rate (df .Ingest24h)}}{{else}}unavailable{{end}}</span></div>
</div>
</div>

<div class="ui-card p-4 xl:col-span-2">
<h2 class="text-lg font-semibold">Storage distribution</h2>
<p class="mt-1 text-sm ui-muted">ctsearch tables by on-disk bytes, from storage-part metadata.</p>
{{if .TableStorageOK}}{{if .TableStorage}}
<div class="mt-4 space-y-3 text-sm">{{range $t := .TableStorage}}
<div>
<div class="flex items-center gap-3"><span class="w-24 shrink-0 truncate font-mono font-medium sm:w-32" title="{{$t.Name}}">{{$t.Name}}</span><div class="ui-track flex-1"><div class="h-2 rounded-sm bg-blue-600" style="width:{{cssPct $t.SharePct}}"></div></div><span class="w-20 shrink-0 text-right font-mono font-medium sm:w-24">{{fmtbytes $t.BytesOnDisk}}</span></div>
<div class="mt-1 text-sm ui-muted"><span title="{{comma $t.Rows}}">{{human $t.Rows}}</span> rows · {{$t.ActiveParts}} parts · {{fmtbytes $t.CompressedBytes}} compressed data · {{pct $t.SharePct}}</div>
</div>
{{end}}</div>
{{else}}<p class="mt-4 text-sm ui-muted">No active parts found for the in-scope ctsearch tables.</p>{{end}}{{else}}<p class="mt-4 text-sm ui-muted">storage distribution unavailable</p>{{end}}
</div>
</div>

<div class="grid items-start gap-3 xl:grid-cols-3">
<div class="ui-card overflow-hidden xl:col-span-2">
<div class="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800"><h2 class="text-lg font-semibold">Top issuers</h2><a class="ui-link text-sm" href="ca">all issuers &rarr;</a></div>
<div class="tw"><table class="ui-table min-w-[48rem]">
<thead><tr><th class="ui-th px-5" data-sort="asc">issuer</th><th class="ui-th text-right" data-sort="desc" data-default>leafs</th><th class="ui-th" data-sort="asc">first seen</th><th class="ui-th" data-sort="desc">last seen</th><th class="ui-th pl-6">share of all issued leafs</th></tr></thead>
<tbody>{{range $c := .TopIssuers}}<tr class="ui-row">
<td class="ui-td px-5 break-all">{{if $c.Name}}<a class="ui-link" href="search?q={{qhref "issuer:" (issuerCN $c.Name)}}">{{$c.Name}}</a>{{else}}<span class="ui-muted">(empty issuer DN)</span>{{end}}</td>
<td class="ui-td text-right font-mono" data-v="{{$c.Leafs}}"><span title="{{comma $c.Leafs}}">{{human $c.Leafs}}</span></td>
<td class="ui-td whitespace-nowrap font-mono" data-v="{{$c.FirstSeen.Unix}}">{{$c.FirstSeen.Format "2006-01-02"}}</td>
<td class="ui-td whitespace-nowrap font-mono" data-v="{{$c.LastSeen.Unix}}">{{$c.LastSeen.Format "2006-01-02"}}</td>
<td class="ui-td pl-6"><div class="flex min-w-44 items-center gap-2"><div class="ui-track w-40"><div class="h-2 rounded-sm bg-blue-600" style="width:{{cssPct (relPct $c.Leafs $.MaxIssuerLeafs)}}"></div></div><span class="text-sm font-medium">{{pct $c.SharePct}}</span></div></td>
</tr>{{end}}</tbody></table></div>
</div>

<div class="ui-card p-4">
<h2 class="text-lg font-semibold">Recovery snapshot</h2>
<div class="mt-4 space-y-3 text-sm">
<div class="flex items-center justify-between gap-3 border-b border-slate-100 pb-3 dark:border-slate-800"><span class="ui-muted">CT logs</span><span class="font-mono font-medium">{{if .MonitoredLogCount}}{{di .MonitoredLogCount}}{{else}}unavailable{{end}}</span></div>
<div class="flex items-center justify-between gap-3 border-b border-slate-100 pb-3 dark:border-slate-800"><span class="ui-muted">snapshot age</span><span class="font-mono font-medium">{{if .RecoveryFileAgeSeconds}}{{age (di64 .RecoveryFileAgeSeconds)}}{{else}}unavailable{{end}}</span></div>
</div>
<a class="ui-btn mt-4 w-full" href="logs">inspect live log coverage</a>
</div>
</div>

<p class="ui-hint">ingest rates are estimates: rows in small parts modified within each window - merge activity can inflate them, batching can lag them. issuer coverage refreshes hourly via issuer-stats-refresh.timer. Storage covers only ctsearch-owned tables in the configured database.</p>
</section>`))

// statsHandler serves a one-shot summary of the dataset. Legacy fields retain
// their best-effort behavior; additions are omitted/nulled when their bounded
// metadata query or local recovery-file read fails.
func statsHandler(w http.ResponseWriter, r *http.Request) {
	qctx, qcancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer qcancel()

	st := statsResponse{}
	one := func(q string, dst []any, args ...any) {
		_ = chConn.QueryRow(qctx, q, args...).Scan(dst...)
	}
	one(`SELECT count() FROM `+flagDBOr()+`.`+flagTableOr(), []any{&st.TotalCerts})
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
			     WHERE domain IN (SELECT domain FROM `+flagIdxOr()+` WHERE cert_index = ?) AND cert_index = ? LIMIT 1`,
				[]any{&st.LastSeen}, st.MaxCertIndex, st.MaxCertIndex)
		} else {
			one(`SELECT timestamp FROM `+flagDBOr()+`.`+flagTableOr()+`
			     WHERE cert_index = ? LIMIT 1`, []any{&st.LastSeen}, st.MaxCertIndex)
		}
	}

	var rows15m, rows1h, rows24h uint64
	if err := chConn.QueryRow(qctx, `SELECT
		sumIf(rows, modification_time > now() - INTERVAL 15 MINUTE AND rows <= 2000000),
		sumIf(rows, modification_time > now() - INTERVAL 1 HOUR AND rows <= 2000000),
		sumIf(rows, modification_time > now() - INTERVAL 24 HOUR AND rows <= 2000000)
		FROM system.parts
		WHERE active AND database = ? AND `+"`table`"+` = ?`, flagDBOr(), flagTableOr()).Scan(&rows15m, &rows1h, &rows24h); err == nil {
		v15, v1h, v24 := float64(rows15m)/15, float64(rows1h)/60, float64(rows24h)/1440
		st.IngestPerMin = v15
		st.Ingest15m = &v15
		st.Ingest1h = &v1h
		st.Ingest24h = &v24
		st.IngestMax = v15
		if v1h > st.IngestMax {
			st.IngestMax = v1h
		}
		if v24 > st.IngestMax {
			st.IngestMax = v24
		}
	}

	if tables, total, err := queryTableStorage(qctx); err == nil {
		st.TableStorage = tables
		st.TableStorageOK = true
		st.TotalStorageBytes = &total
		for _, t := range tables {
			if t.Name == flagTableOr() {
				st.StorageBytes = t.BytesOnDisk
				st.ActiveParts = t.ActiveParts
				break
			}
		}
	}

	st.MonitoredLogCount, st.RecoveryFileAgeSeconds = recoverySnapshot(*flagCTIndex)

	one(`SELECT uniq(name), sum(leafs) FROM `+flagDBOr()+`.issuer_stats`, []any{&st.IssuerDNs, &st.IssuedLeafs})
	if st.TotalCerts > 0 {
		st.IssuerCover = float64(st.IssuedLeafs) / float64(st.TotalCerts) * 100
	}
	rows, err := chConn.Query(qctx,
		`SELECT name, sum(leafs), min(first_seen), max(last_seen)
		 FROM `+flagDBOr()+`.issuer_stats
		 GROUP BY name ORDER BY sum(leafs) DESC LIMIT 10`)
	if err == nil {
		var top []caRow
		var scanErr error
		for rows.Next() {
			var c caRow
			if scanErr = rows.Scan(&c.Name, &c.Leafs, &c.FirstSeen, &c.LastSeen); scanErr != nil {
				break
			}
			top = append(top, c)
		}
		iterErr := rows.Err()
		rows.Close()
		if scanErr == nil && iterErr == nil {
			if st.IssuedLeafs > 0 {
				for i := range top {
					top[i].SharePct = float64(top[i].Leafs) / float64(st.IssuedLeafs) * 100
				}
			}
			for _, c := range top {
				if c.Leafs > st.MaxIssuerLeafs {
					st.MaxIssuerLeafs = c.Leafs
				}
			}
			st.TopIssuers = top
		}
	} else if rows != nil {
		rows.Close()
	}

	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	headTpl.Execute(w, formData{Base: base, Compact: true, Active: "stats"})
	statsTpl.Execute(w, st)
	io.WriteString(w, pageClose)
}
