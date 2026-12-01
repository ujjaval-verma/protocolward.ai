// SPDX-License-Identifier: Apache-2.0

package obs

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// DefaultAsyncBufferBytes bounds the queued log bytes for every level.
const DefaultAsyncBufferBytes = 1 << 20

// DefaultAsyncReserveBytes is extra room that only WARN and ERROR lines may
// use, so they survive a backlog that is already dropping INFO lines.
const DefaultAsyncReserveBytes = 256 << 10

// initialBufferBytes is the starting capacity of each of the two buffers.
// They grow on demand up to the queue limit.
const initialBufferBytes = 64 << 10

// AsyncWriter is a bounded asynchronous io.Writer for log output. Write
// copies the line into a queue and returns; one background goroutine writes
// the queue to the output. Before Close, Write never calls the output, so a
// slow or stalled reader of the output never blocks the logging goroutine.
//
// Contract: each Write must be one complete log line. slog.JSONHandler
// guarantees this (one Write per record). A line is queued whole or dropped
// whole, never split.
//
// When the queue is full, Write drops the new line and counts it (Dropped).
// It never blocks and returns no error for a drop.
//
// Construct it only through NewAsyncWriter, and call Close on the way out of
// the process.
type AsyncWriter struct {
	out          io.Writer
	maxBytes     int
	reserveBytes int

	mu      sync.Mutex
	buf     []byte // pending bytes; written by the drain goroutine
	spare   []byte // the drain goroutine's recycled buffer
	dropped uint64 // lines dropped since the drain goroutine last took the count
	direct  bool   // set once Close has drained the queue: Write goes to out

	droppedTotal atomic.Uint64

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
	if len(a.buf) > 0 && len(a.buf)+len(p) > a.maxBytes {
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

// Dropped returns the number of lines dropped since construction. It never
// blocks, not even while a direct write after Close is stalled in the output.
func (a *AsyncWriter) Dropped() uint64 { return a.droppedTotal.Load() }

// Close writes everything queued before it, stops the drain goroutine and
// switches Write to direct writes. It waits at most until ctx is done. It is
// idempotent and safe to call concurrently; every call waits for the same
// drain. After a Close that timed out, the drain goroutine may stay blocked
// in the output's Write, so call Close only on the way out of the process.
func (a *AsyncWriter) Close(ctx context.Context) error {
	a.stopOnce.Do(func() { close(a.stop) })
	select {
	case <-a.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("obs: log flush did not finish: %w", ctx.Err())
	}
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
	a.mu.Unlock()

	_, _ = a.out.Write(batch)

	a.mu.Lock()
	a.spare = batch[:0]
	a.mu.Unlock()
	return true
}
