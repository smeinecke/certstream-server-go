package certificatetransparency

import (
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
	next    int64

	pending map[int64]seqItem
	out     chan<- models.Entry
}

type seqItem struct {
	entry   models.Entry
	parseOK bool
}

func newSequencer(startIndex int64, out chan<- models.Entry) *sequencer {
	return &sequencer{next: startIndex, pending: map[int64]seqItem{}, out: out}
}

// offer registers one completed entry at its log index and emits every entry
// that became contiguously ready. Entries with parseOK=false are holes: they
// advance the sequence without emitting, matching the previous drop-on-error
// behavior. Must be called with monotonically increasing first-arrival order
// NOT guaranteed - arbitrary interleaving is fine, that is the point.
func (s *sequencer) offer(idx int64, entry models.Entry, parseOK bool) {
	if idx < s.next {
		// already emitted or superseded (e.g. scanner restart overlap) -
		// dropping is correct: the position tracker is already past it.
		return
	}
	s.pending[idx] = seqItem{entry: entry, parseOK: parseOK}
	for {
		it, ok := s.pending[s.next]
		if !ok {
			return
		}
		delete(s.pending, s.next)
		s.next++
		if it.parseOK {
			// blocking send: applies downstream backpressure up through
			// the scanner pipeline, bounding the reorder window by the
			// scanner's own buffer sizes.
			s.out <- it.entry
		}
	}
}

// depth reports the reorder buffer occupancy - diagnostic for windows that
// stall because one missing index blocks the contiguous prefix.
func (s *sequencer) depth() int { return len(s.pending) }
