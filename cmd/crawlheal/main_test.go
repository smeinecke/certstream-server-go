package main

import "testing"

func TestMissing(t *testing.T) {
	cov := 63.0
	e := logEntry{TreeSize: 1000, Coverage: &cov}
	if got := missing(e); got != 370 {
		t.Fatalf("missing = %d, want 370", got)
	}
	// no probe data -> zero (never a candidate)
	if got := missing(logEntry{}); got != 0 {
		t.Fatalf("missing without coverage = %d, want 0", got)
	}
	// over-100% coverage clamps to zero
	hot := 101.0
	if got := missing(logEntry{TreeSize: 100, Coverage: &hot}); got != 0 {
		t.Fatalf("missing over-covered = %d, want 0", got)
	}
}

func TestUnitName(t *testing.T) {
	cases := map[string]string{
		"ct.googleapis.com/logs/us1/argon2027h1": "ct.googleapis.com-logs-us1-argon2027h1",
		"https://elephant2027h1.ct.sectigo.com":  "elephant2027h1.ct.sectigo.com",
		"hetu2027.trustasia.com/hetu2027":        "hetu2027.trustasia.com-hetu2027",
	}
	for in, want := range cases {
		if got := unitName(in); got != want {
			t.Errorf("unitName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCovVal(t *testing.T) {
	if covVal(logEntry{}) != 0 {
		t.Fatal("nil coverage must be 0")
	}
	c := 42.5
	if covVal(logEntry{Coverage: &c}) != 42.5 {
		t.Fatal("coverage passthrough broken")
	}
}
