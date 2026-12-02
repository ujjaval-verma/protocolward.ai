// SPDX-License-Identifier: Apache-2.0

package obs

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
)

// DefaultAsyncBufferBytes bounds the queued log bytes for every level.
const DefaultAsyncBufferBytes = 1 << 20

// DefaultAsyncReserveBytes is extra room that only WARN and ERROR lines may
// use, so they survive a backlog that is already dropping INFO lines.
const DefaultAsyncReserveBytes = 256 << 10

// levelScanBytes is how far into a line the writer looks for the
// JSONHandler's "level" key. The handler writes "time" then "level" first.
const levelScanBytes = 96

// dropReportMsg and dropRemediation are the drop report's operator-facing
// text.
const (
	dropReportMsg   = "log: lines dropped; log output fell behind"
	dropRemediation = "ward logged faster than it could write to stdout: either a burst of queries " +
		"larger than the log queue or a slow or stopped stdout reader (journald, docker, a pipe). " +
		"For bursts, raise log_buffer in ward.yaml: a burst of N queries needs about N x 512 bytes " +
		"(default 1MiB, maximum 16MiB). Or set log_level: warn to stop the per-query info lines, " +
		"which also helps once log_buffer is at its maximum, and check the reader if drops continue. " +
		"GET /healthz on the dashboard reports the running total as log_dropped. " +
		"Dropped lines are not recoverable: the dashboard keeps only the most recent decisions"
)

var (
	levelKey   = []byte(`"level":"`)
	levelWarn  = []byte("WARN")
	levelError = []byte("ERROR")
)

// initialBufferBytes is the starting capacity of each of the two buffers.
// They grow on demand up to the queue limit.
const initialBufferBytes = 64 << 10

// AsyncWriter is a bounded asynchronous io.Writer for log output. Write
// copies the line into a queue and returns; one background goroutine writes
// the queue to the output. Before Close, Write never calls the output, so a
// slow or stalled reader of the output never blocks the logging goroutine.
// After Close, Write calls the output directly.
//
// Contract: each Write must be one complete log line. slog.JSONHandler
// guarantees this (one Write per record). A line is queued whole or dropped
// whole, never split.
//
// When the queue is full, Write drops the new line and counts it (Dropped).
// It never blocks and returns no error for a drop. WARN and ERROR lines
// (read from the JSONHandler's "level" field) have extra reserved room. The
// drain goroutine reports drops, and bytes the output failed to take, in an
// ERROR line it writes to the output directly, so the report itself is never
// dropped and a failed write is never retried.
//
// Construct it only through NewAsyncWriter, and call Close on the way out of
// the process.
type AsyncWriter struct {
	out          io.Writer
	maxBytes     int
	reserveBytes int

	mu       sync.Mutex
	buf      []byte // pending bytes; written by the drain goroutine
	spare    []byte // the drain goroutine's recycled buffer
	inFlight int    // length of the batch the drain goroutine is writing
	dropped  uint64 // lines dropped since the drain goroutine last took the count
	direct   bool   // set once Close has drained the queue: Write goes to out

	droppedTotal atomic.Uint64

	// Owned by the drain goroutine: only it touches them before done is
	// closed, and Close reads lostTotal only after <-done.
	lostBytes int64 // bytes the output failed to take since the last report
	lostTotal int64 // every byte the output failed to take, reports included
	report    *slog.Logger

	notify   chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

// NewAsyncWriter returns an AsyncWriter on out and starts its drain
// goroutine. Normal lines are dropped once maxBytes are queued; WARN and
// ERROR lines may use reserveBytes more. A line longer than its limit is
// still accepted into an empty queue.
func NewAsyncWriter(out io.Writer, maxBytes, reserveBytes int) *AsyncWriter {
	a := &AsyncWriter{
		out:          out,
		maxBytes:     maxBytes,
		reserveBytes: reserveBytes,
		buf:          make([]byte, 0, initialBufferBytes),
		spare:        make([]byte, 0, initialBufferBytes),
		notify:       make(chan struct{}, 1),
		stop:         make(chan struct{}),
		done:         make(chan struct{}),
	}
	a.report = slog.New(slog.NewJSONHandler(reportSink{a}, nil))
	go a.run()
	return a
}

// Write queues p, one complete log line, and returns len(p), nil. Before
// Close it never calls the output. A line that does not fit is dropped and
// counted. After Close has drained the queue, Write writes p to the output
// directly and returns the output's result.
func (a *AsyncWriter) Write(p []byte) (int, error) {
	a.mu.Lock()
	if a.direct {
		defer a.mu.Unlock()
		return a.out.Write(p)
	}
	if len(a.buf) > 0 && len(a.buf)+len(p) > a.limit(p) {
		a.dropped++
		a.droppedTotal.Add(1)
		a.mu.Unlock()
		return len(p), nil
	}
	a.buf = append(a.buf, p...)
	a.mu.Unlock()
	select {
	case a.notify <- struct{}{}:
	default: // a wake-up is already pending
	}
	return len(p), nil
}

// limit is the queue bound for line p: maxBytes, plus reserveBytes for a
// WARN or ERROR line.
func (a *AsyncWriter) limit(p []byte) int {
	if highPriority(p) {
		return a.maxBytes + a.reserveBytes
	}
	return a.maxBytes
}

// highPriority reports whether line p is a WARN or ERROR line (WARN+2 and
// similar offsets included), judged by the JSONHandler's "level":"…" field
// within the first levelScanBytes bytes. A line without it is normal.
func highPriority(p []byte) bool {
	i := bytes.Index(p[:min(len(p), levelScanBytes)], levelKey)
	if i < 0 {
		return false
	}
	v := p[i+len(levelKey):]
	return bytes.HasPrefix(v, levelWarn) || bytes.HasPrefix(v, levelError)
}

// Dropped returns the number of lines dropped since construction. It never
// blocks, not even while a direct write after Close is stalled in the output.
func (a *AsyncWriter) Dropped() uint64 { return a.droppedTotal.Load() }

// Close writes everything queued before it, stops the drain goroutine and
// switches Write to direct writes. It waits at most until ctx is done. It is
// idempotent and safe to call concurrently; every call waits for the same
// drain. It returns an error naming the bytes the output failed to take, or,
// on timeout, the bytes not yet written and the lines dropped (reported or
// not). After a Close that timed out, the
// drain goroutine may stay blocked in the output's Write, so call Close only
// on the way out of the process.
func (a *AsyncWriter) Close(ctx context.Context) error {
	a.stopOnce.Do(func() { close(a.stop) })
	select {
	case <-a.done:
		return a.closeResult()
	case <-ctx.Done():
		select {
		case <-a.done: // the drain finished too: not a timeout
			return a.closeResult()
		default:
		}
		a.mu.Lock()
		pending := len(a.buf) + a.inFlight
		unreported := a.dropped
		a.mu.Unlock()
		return fmt.Errorf("obs: log flush did not finish: %d bytes of log output were not written to stdout "+
			"and %d log lines were dropped (%d since start); "+
			"check the process reading ward's stdout (journald, docker, a pipe): it stopped reading",
			pending, unreported, a.droppedTotal.Load())
	}
}

// closeResult is Close's result once the drain goroutine has exited.
func (a *AsyncWriter) closeResult() error {
	if a.lostTotal > 0 {
		return fmt.Errorf("obs: %d bytes of log output could not be written to stdout (write error); "+
			"check that ward's stdout is open and its reader is running", a.lostTotal)
	}
	return nil
}

// run is the drain goroutine: it writes the queue to the output whenever
// Write signals, and makes a final pass when Close asks it to stop.
func (a *AsyncWriter) run() {
	defer close(a.done)
	for {
		select {
		case <-a.notify:
			for a.drainOnce(false) {
			}
		case <-a.stop:
			for a.drainOnce(true) {
			}
			return
		}
	}
}

// drainOnce writes the queued bytes to the output in one Write, outside the
// mutex. It reports false when the queue was empty. When stopping and the
// queue is empty, it switches Write to direct mode under the same lock, so
// a direct write can never overtake a queued line.
func (a *AsyncWriter) drainOnce(stopping bool) bool {
	a.mu.Lock()
	if len(a.buf) == 0 {
		if stopping {
			a.direct = true
		}
		a.mu.Unlock()
		return false
	}
	batch := a.buf
	a.buf, a.spare = a.spare[:0], nil
	a.inFlight = len(batch)
	dropped := a.dropped
	a.dropped = 0
	a.mu.Unlock()

	n, err := a.out.Write(batch)
	if lost := unwritten(len(batch), n, err); lost > 0 {
		a.lostBytes += lost
		a.lostTotal += lost
	}

	a.mu.Lock()
	a.spare = batch[:0]
	a.inFlight = 0 // the batch is written: a stall in the report must not count it
	a.mu.Unlock()
	if dropped > 0 || a.lostBytes > 0 {
		a.writeReport(dropped)
	}
	return true
}

// writeReport writes the ERROR drop report straight to the output, never
// through the queue, then zeroes lostBytes. Only the drain goroutine calls it.
func (a *AsyncWriter) writeReport(dropped uint64) {
	attrs := []any{"dropped", dropped, "dropped_total", a.droppedTotal.Load()}
	if a.lostBytes > 0 {
		attrs = append(attrs, "lost_bytes", a.lostBytes)
	}
	attrs = append(attrs, "remediation", dropRemediation)
	a.lostBytes = 0
	a.report.Error(dropReportMsg, attrs...)
}

// reportSink is the drop report's output. Bytes the output fails to take
// count toward lostTotal only, so a failed report is counted but never
// reported again. Only the drain goroutine writes to it.
type reportSink struct{ a *AsyncWriter }

func (r reportSink) Write(p []byte) (int, error) {
	n, err := r.a.out.Write(p)
	r.a.lostTotal += unwritten(len(p), n, err)
	return n, err
}

// unwritten returns how many bytes of a size-byte Write that returned
// (n, err) the output did not take.
func unwritten(size, n int, err error) int64 {
	if err == nil && n >= size {
		return 0
	}
	return int64(size - min(max(n, 0), size))
}
