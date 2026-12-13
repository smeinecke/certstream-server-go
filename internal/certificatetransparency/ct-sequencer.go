package certificatetransparency

import (
	"log"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

// sequencer restores index order for entries that complete out of order.
//
// With ParallelFetch > 1 the scanner's batch fetches finish in arbitrary
// order, so callbacks fire with scrambled indexes inside a bounded window.
// Position tracking downstream assumes contiguous coverage - the persisted
// ct index is the resume point, and entries behind it are never revisited.
// Emitting out of order would therefore manufacture holes exactly where the
// mechanism is meant to prevent them. The sequencer buffers completions in a
// map keyed by index and emits only the contiguous prefix.
//
// Not concurrency-safe by design: the scanner callbacks driving it run in a
// single matcher goroutine (NumWorkers == 1), and parsing is cheap enough
// (~43us) that one consumer is never the bottleneck - fetch latency is.
type sequencer struct {
	next int64
	url  string

	pending  map[int64]seqItem
	out      chan<- models.Entry
	gapSince int64 // unix seconds when the current gap first stalled; 0 = no stall
}

type seqItem struct {
	entry   models.Entry
	parseOK bool
}

func newSequencer(startIndex int64, url string, out chan<- models.Entry) *sequencer {
	return &sequencer{next: startIndex, url: url, pending: map[int64]seqItem{}, out: out}
}

// emit drains the contiguous prefix of pending entries into the output channel.
func (s *sequencer) emit() {
	advanced := false
	for {
		it, ok := s.pending[s.next]
		if !ok {
			break
		}
		delete(s.pending, s.next)
		s.next++
		advanced = true
		if it.parseOK {
			// blocking send: applies downstream backpressure up through
			// the scanner pipeline, bounding the reorder window by the
			// scanner's own buffer sizes.
			s.out <- it.entry
		}
	}
	if advanced || len(s.pending) == 0 {
		s.gapSince = 0
	}
}

// depth reports the reorder buffer occupancy - diagnostic for windows that
// stall because one missing index blocks the contiguous prefix.
func (s *sequencer) depth() int { return len(s.pending) }

// skipMinPending and skipMaxGapAge bound the wedge detection. A stuck
// contiguous prefix is only treated as permanently lost when BOTH hold:
// enough entries pile up behind the gap to prove the scan is making progress
// elsewhere, AND the gap has persisted far longer than any fetch backoff
// cycle (worst case ~30s per attempt, typically resolving within 1-3min on
// throttled logs). Counting alone is unsound: a batch in retry-backoff is
// still in flight while parallel workers race ahead - count-based skipping
// manufactured real holes on exactly the throttled logs.
const skipMinPending = 2 * parallelFetchWorkers * scanBatchSize
const skipMaxGapAge = 5 * 60 // seconds

// offer registers one completed entry at its log index and emits every entry
// that became contiguously ready. Entries with parseOK=false are holes: they
// advance the sequence without emitting, matching the previous drop-on-error
// behavior. Arbitrary completion interleaving is fine, that is the point.
//
// If the contiguous prefix stalls because an entry was dropped upstream of
// the callbacks (the scanner skips leaves it cannot structurally decode
// without invoking any callback), the wait would be infinite: offer counts
// ahead of the stuck index prove it is not part of any in-flight batch once
// they exceed the bounded reorder window. The gap is then skipped with a loud
// log - converting a silent permanent wedge into a loud bounded hole.
func (s *sequencer) offer(idx int64, entry models.Entry, parseOK bool) {
	if idx < s.next {
		// already emitted or superseded (e.g. scanner restart overlap) -
		// dropping is correct: the position tracker is already past it.
		return
	}
	s.pending[idx] = seqItem{entry: entry, parseOK: parseOK}
	s.emit()

	if len(s.pending) > skipMinPending {
		now := time.Now().Unix()
		if s.gapSince == 0 {
			s.gapSince = now
			return
		}
		if now-s.gapSince < skipMaxGapAge {
			return
		}
		var minKey int64 = -1
		for k := range s.pending {
			if minKey == -1 || k < minKey {
				minKey = k
			}
		}
		if minKey > s.next {
			log.Printf("sequencer[%s]: index %d never arrived (%d entries pending, gap stalled %ds) - skipping %d permanently lost entries\n",
				s.url, s.next, len(s.pending), now-s.gapSince, minKey-s.next)
			s.next = minKey
			s.emit()
		}
	}
}
