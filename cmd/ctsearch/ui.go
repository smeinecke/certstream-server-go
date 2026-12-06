package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"html/template"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
)

//go:embed static/app.css
var appCSS string

var appCSSETag = cssETag(appCSS)

// cssVerShort is the cache-busting stylesheet version: short content hash,
// stable per binary, so every deploy invalidates browser caches automatically.
func cssVerShort() string {
	return strings.Trim(appCSSETag, `"`)[:12]
}

func cssETag(css string) string {
	sum := sha256.Sum256([]byte(css))
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func cssPct(v float64) template.CSS {
	return template.CSS(strconv.FormatFloat(clampPct(v), 'f', 2, 64) + "%")
}

func donutStyle(v float64) template.CSS {
	p := clampPct(v)
	n := strconv.FormatFloat(p, 'f', 2, 64)
	return template.CSS("background:conic-gradient(#2563eb 0 " + n + "%,rgba(148,163,184,.28) " + n + "% 100%)")
}

func derefFloat(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}

func derefUint(v *uint64) uint64 {
	if v == nil {
		return 0
	}
	return *v
}

func derefInt(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

func derefInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

func ratioPct(v, d float64) float64 {
	if d <= 0 || math.IsNaN(v) || math.IsNaN(d) {
		return 0
	}
	return v / d * 100
}

func relPct(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d) * 100
}

func trimFloat(v float64) string {
	s := strconv.FormatFloat(v, 'f', 1, 64)
	return strings.TrimSuffix(strings.TrimSuffix(s, "0"), ".")
}

func compactFloat(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	abs := math.Abs(v)
	switch {
	case abs >= 1e9:
		return trimFloat(v/1e9) + "B"
	case abs >= 1e6:
		return trimFloat(v/1e6) + "M"
	case abs >= 1e3:
		return trimFloat(v/1e3) + "k"
	default:
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
}

func compactUint(v uint64) string { return compactFloat(float64(v)) }

// compactInt64 adapts compactFloat for signed values (lag is stored signed).
func compactInt64(n int64) string { return compactFloat(float64(n)) }

func commaUint(v uint64) string {
	s := strconv.FormatUint(v, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func formatBytes(v uint64) string {
	const unit = 1024
	if v < unit {
		return strconv.FormatUint(v, 10) + " B"
	}
	value := float64(v)
	for _, suffix := range []string{"KiB", "MiB", "GiB", "TiB", "PiB"} {
		value /= unit
		if value < unit {
			return strconv.FormatFloat(value, 'f', 1, 64) + " " + suffix
		}
	}
	return strconv.FormatFloat(value, 'f', 1, 64) + " EiB"
}

func formatRate(v float64) string { return compactFloat(v) + "/min" }

func formatPct(v float64) string {
	return strconv.FormatFloat(v, 'f', 1, 64) + "%"
}

func formatAge(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	if sec < 60 {
		return strconv.FormatInt(sec, 10) + "s"
	}
	if sec < 3600 {
		return strconv.FormatInt(sec/60, 10) + "m"
	}
	if sec < 86400 {
		return strconv.FormatInt(sec/3600, 10) + "h " + strconv.FormatInt((sec%3600)/60, 10) + "m"
	}
	return strconv.FormatInt(sec/86400, 10) + "d " + strconv.FormatInt((sec%86400)/3600, 10) + "h"
}

func floatPtr(v float64) *float64 { return &v }

func pctNum(v float64) string {
	return strconv.FormatFloat(clampPct(v), 'f', 1, 64)
}

func coverageClass(v float64) string {
	switch {
	case v >= 99:
		return "bg-emerald-500"
	case v >= 90:
		return "bg-amber-500"
	default:
		return "bg-red-500"
	}
}

func chartColor(i int) string {
	colors := []string{"bg-blue-600", "bg-cyan-500", "bg-violet-500", "bg-amber-500", "bg-emerald-500", "bg-slate-400"}
	return colors[i%len(colors)]
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func appCSSHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
	w.Header().Set("ETag", appCSSETag)
	if r.Header.Get("If-None-Match") == appCSSETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = io.WriteString(w, appCSS)
}
