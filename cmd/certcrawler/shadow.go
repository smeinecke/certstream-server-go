// shadow.go - shadow client for the certdedup RAM-first dedup prototype.
//
// During the shadow phase the ClickHouse prefilter remains authoritative for
// every production decision. This client watches the same key traffic in the
// background, comparing answers and feeding certdedup the keys it is missing:
// novel keys plus keys ClickHouse knows but certdedup does not (self-healing
// bootstrap - the traffic-relevant working set teaches itself into the
// prototype, and the divergence curve is the retention evidence).
//
// Everything here is strictly non-blocking and fail-open: shadow work runs in
// a single actor goroutine behind a bounded queue, tasks drop when the queue
// is full, and no error ever propagates into the production path.

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"sync/atomic"
	"time"
)

type shadowTask struct {
	allKeys []string        // uniq dedup keys of the group (hex)
	known   map[string]bool // keys clickhouse reported as present
	fresh   []string        // keys clickhouse judged novel
}

type shadowClient struct {
	tasks chan shadowTask

	// metrics, all atomic
	queried     atomic.Int64
	chHitCdHit  atomic.Int64
	chHitCdMiss atomic.Int64 // bootstrap gap - certdedup still learning
	cdHitChMiss atomic.Int64 // certdedup knows keys clickhouse lost
	puts        atomic.Int64
	dropped     atomic.Int64 // tasks dropped on queue backpressure
	errors      atomic.Int64
	done        chan struct{}
}

func newShadowClient() *shadowClient {
	sc := &shadowClient{
		tasks: make(chan shadowTask, 64),
		done:  make(chan struct{}),
	}
	go sc.run()
	go sc.logLoop()
	return sc
}

func (sc *shadowClient) logLoop() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-sc.done:
			return
		case <-t.C:
			q := sc.queried.Load()
			if q == 0 {
				continue
			}
			log.Printf("certdedup shadow: queried=%d ch-hit/cd-hit=%d ch-hit/cd-miss=%d cd-hit/ch-miss=%d puts=%d dropped=%d errors=%d",
				q, sc.chHitCdHit.Load(), sc.chHitCdMiss.Load(), sc.cdHitChMiss.Load(),
				sc.puts.Load(), sc.dropped.Load(), sc.errors.Load())
		}
	}
}

// submit enqueues shadow work without ever blocking the production path.
func (sc *shadowClient) submit(t shadowTask) {
	select {
	case sc.tasks <- t:
	default:
		sc.dropped.Add(1)
	}
}

func writeFrame(w io.Writer, op byte, payload []byte) error {
	if err := binary.Write(w, binary.LittleEndian, op); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(payload))); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var op byte
	if err := binary.Read(r, binary.LittleEndian, &op); err != nil {
		return 0, nil, err
	}
	var ln uint32
	if err := binary.Read(r, binary.LittleEndian, &ln); err != nil {
		return 0, nil, err
	}
	if ln > 1<<20 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	payload := make([]byte, ln)
	_, err := io.ReadFull(r, payload)
	return op, payload, err
}

func keysPayload(keys []string) ([]byte, error) {
	out := make([]byte, 2, 2+len(keys)*16)
	out[0] = byte(len(keys))
	out[1] = byte(len(keys) >> 8)
	var buf [16]byte
	for _, k := range keys {
		b, err := hex.DecodeString(k)
		if err != nil {
			return nil, err
		}
		if len(b) != 16 {
			return nil, fmt.Errorf("dedup key %q is %d bytes, want 16", k, len(b))
		}
		copy(buf[:], b)
		out = append(out, buf[:]...)
	}
	return out, nil
}

func (sc *shadowClient) run() {
	var conn net.Conn
	connect := func() net.Conn {
		for {
			c, err := net.DialTimeout("tcp", *flagShadowAddr, 5*time.Second)
			if err == nil {
				return c
			}
			select {
			case <-sc.done:
				return nil
			case <-time.After(5 * time.Second):
			}
		}
	}
	conn = connect()
	if conn == nil {
		return
	}

	for {
		select {
		case <-sc.done:
			return
		case t := <-sc.tasks:
			for {
				if err := sc.process(conn, t); err != nil {
					sc.errors.Add(1)
					conn.Close()
					conn = connect()
					if conn == nil {
						return
					}
					continue
				}
				break
			}
		}
	}
}

func (sc *shadowClient) process(conn net.Conn, t shadowTask) error {
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// filter query over all uniq keys, in batches matching the protocol limit
	const batch = 3000
	cdPresent := map[string]bool{}
	for start := 0; start < len(t.allKeys); start += batch {
		end := start + batch
		if end > len(t.allKeys) {
			end = len(t.allKeys)
		}
		chunk := t.allKeys[start:end]
		payload, err := keysPayload(chunk)
		if err != nil {
			return err
		}
		if err := writeFrame(conn, 1, payload); err != nil {
			return err
		}
		status, bitmap, err := readFrame(conn)
		if err != nil {
			return err
		}
		if status != 0 {
			return io.ErrUnexpectedEOF
		}
		for i, k := range chunk {
			if i/8 < len(bitmap) && bitmap[i/8]&(1<<(i%8)) != 0 {
				cdPresent[k] = true
			}
		}
		sc.queried.Add(int64(len(chunk)))
	}

	// divergence accounting
	toPut := make([]string, 0, len(t.fresh))
	toPut = append(toPut, t.fresh...)
	for k := range t.known {
		if cdPresent[k] {
			sc.chHitCdHit.Add(1)
		} else {
			sc.chHitCdMiss.Add(1)
			toPut = append(toPut, k) // self-healing backfill
		}
	}
	for k := range cdPresent {
		if !t.known[k] {
			sc.cdHitChMiss.Add(1)
		}
	}

	// puts
	for start := 0; start < len(toPut); start += batch {
		end := start + batch
		if end > len(toPut) {
			end = len(toPut)
		}
		payload, err := keysPayload(toPut[start:end])
		if err != nil {
			return err
		}
		if err := writeFrame(conn, 2, payload); err != nil {
			return err
		}
		status, _, err := readFrame(conn)
		if err != nil {
			return err
		}
		if status != 0 {
			return io.ErrUnexpectedEOF
		}
		sc.puts.Add(int64(end - start))
	}
	return nil
}
