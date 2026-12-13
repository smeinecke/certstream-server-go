package certificatetransparency

import (
	"testing"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

func testEntry(idx int64) models.Entry {
	e := models.Entry{}
	e.Data.CertIndex = uint64(idx)
	return e
}

// collect drains n emitted entries from the channel without blocking forever.
func collect(out chan models.Entry, n int) []int64 {
	got := []int64{}
	for len(got) < n {
		select {
		case e := <-out:
			got = append(got, int64(e.Data.CertIndex))
		default:
			return got
		}
	}
	return got
}

func TestSequencerReordersOutOfOrderCompletion(t *testing.T) {
	out := make(chan models.Entry, 64)
	s := newSequencer(100, out)

	// completion order scrambled within a window, as parallel fetches produce
	for _, idx := range []int64{102, 100, 103, 101, 105, 104} {
		s.offer(idx, testEntry(idx), true)
	}
	got := collect(out, 6)
	want := []int64{100, 101, 102, 103, 104, 105}
	if len(got) != len(want) {
		t.Fatalf("emitted %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("position %d: got %d want %d (full %v)", i, got[i], want[i], got)
		}
	}
}

func TestSequencerHoldsOnGap(t *testing.T) {
	out := make(chan models.Entry, 64)
	s := newSequencer(100, out)

	s.offer(101, testEntry(101), true) // gap at 100 - nothing may emit
	if got := collect(out, 1); len(got) != 0 {
		t.Fatalf("emitted despite gap: %v", got)
	}
	s.offer(100, testEntry(100), true) // gap closes - both emit in order
	got := collect(out, 2)
	if len(got) != 2 || got[0] != 100 || got[1] != 101 {
		t.Fatalf("got %v, want [100 101]", got)
	}
}

func TestSequencerParseErrorAdvancesWithoutEmitting(t *testing.T) {
	out := make(chan models.Entry, 64)
	s := newSequencer(100, out)

	s.offer(101, testEntry(101), true)
	s.offer(100, models.Entry{}, false) // parse error hole at 100
	got := collect(out, 1)
	// 101 must emit (the hole advances the sequence) but 100 must not appear
	if len(got) != 1 || got[0] != 101 {
		t.Fatalf("got %v, want [101]", got)
	}
}

func TestSequencerDropsStaleIndexes(t *testing.T) {
	out := make(chan models.Entry, 64)
	s := newSequencer(100, out)

	s.offer(100, testEntry(100), true)
	s.offer(100, testEntry(100), true) // duplicate - must not re-emit or corrupt
	s.offer(99, testEntry(99), true)   // stale - must drop silently
	got := collect(out, 3)
	if len(got) != 1 || got[0] != 100 {
		t.Fatalf("got %v, want exactly [100]", got)
	}
	if s.next != 101 {
		t.Fatalf("next = %d, want 101", s.next)
	}
}
