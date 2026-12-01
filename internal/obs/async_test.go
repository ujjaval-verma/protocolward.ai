// SPDX-License-Identifier: Apache-2.0

package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"protocolward.ai/ward/internal/obs"
)

// waitLimit bounds every wait in these tests, so a broken writer fails the
// test instead of hanging it.
const waitLimit = 5 * time.Second

// gatedWriter is a token-gated output. Each Write signals on entered, then
// waits for one token before it stores p. releaseAll closes tokens, which
// lets every later Write through.
type gatedWriter struct {
	entered chan struct{}
	tokens  chan struct{}
	once    sync.Once
	mu      sync.Mutex
	buf     bytes.Buffer
}

func newGatedWriter(t *testing.T) *gatedWriter {
	t.Helper()
	g := &gatedWriter{entered: make(chan struct{}, 64), tokens: make(chan struct{})}
	t.Cleanup(g.releaseAll)
	return g
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	select {
	case g.entered <- struct{}{}:
	default: // only reached once the test has stopped watching entered
	}
	<-g.tokens
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

func (g *gatedWriter) releaseAll() { g.once.Do(func() { close(g.tokens) }) }

func (g *gatedWriter) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

// waitEntered waits until the output's next Write has started.
func waitEntered(t *testing.T, g *gatedWriter) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(waitLimit):
		t.Fatal("the output's Write was not called")
	}
}

// syncBuffer is a bytes.Buffer that is safe for concurrent use.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// levelLine builds a line shaped like slog.JSONHandler output, padded in msg
// to exactly n bytes including the trailing newline.
func levelLine(t *testing.T, level string, n int) []byte {
	t.Helper()
	head := `{"time":"2026-01-01T00:00:00Z","level":"` + level + `","msg":"`
	pad := n - len(head) - len("\"}\n")
	if pad < 0 {
		t.Fatalf("a %s line needs at least %d bytes, asked for %d", level, n-pad, n)
	}
	return []byte(head + strings.Repeat("x", pad) + "\"}\n")
}

func infoLine(t *testing.T, n int) []byte {
	t.Helper()
	return levelLine(t, "INFO", n)
}

func splitLines(s string) []string {
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func closeWithin(t *testing.T, aw *obs.AsyncWriter, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return aw.Close(ctx)
}

func mustWrite(t *testing.T, aw *obs.AsyncWriter, p []byte) {
	t.Helper()
	n, err := aw.Write(p)
	if n != len(p) || err != nil {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(p))
	}
}

func TestAsyncWriter_WriteDoesNotWaitForOutput(t *testing.T) {
	g := newGatedWriter(t)
	aw := obs.NewAsyncWriter(g, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	var want strings.Builder
	start := time.Now()
	for i := range 100 {
		line := fmt.Sprintf("line %03d\n", i)
		want.WriteString(line)
		mustWrite(t, aw, []byte(line))
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("100 writes took %v with a stalled output; Write must not wait for it", d)
	}
	g.releaseAll()
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := g.String(); got != want.String() {
		t.Fatalf("output:\n%s\nwant:\n%s", got, want.String())
	}
}

func TestAsyncWriter_ConcurrentLinesStayWholeAndOrdered(t *testing.T) {
	out := &syncBuffer{}
	aw := obs.NewAsyncWriter(out, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	logger := slog.New(slog.NewJSONHandler(aw, nil))
	const goroutines, perG = 8, 500
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range perG {
				logger.Info("line", "g", g, "i", i)
			}
		})
	}
	wg.Wait()
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lines := splitLines(out.String())
	if len(lines) != goroutines*perG {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perG)
	}
	next := make([]int, goroutines)
	for _, l := range lines {
		var rec struct{ G, I int }
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("line is not whole JSON: %q: %v", l, err)
		}
		if rec.I != next[rec.G] {
			t.Fatalf("goroutine %d: got i=%d, want %d", rec.G, rec.I, next[rec.G])
		}
		next[rec.G]++
	}
}

func TestAsyncWriter_CloseIsIdempotentAndConcurrent(t *testing.T) {
	out := &syncBuffer{}
	aw := obs.NewAsyncWriter(out, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	for i := range 50 {
		mustWrite(t, aw, fmt.Appendf(nil, "line %02d\n", i))
	}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { errs <- closeWithin(t, aw, 2*time.Second) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Close: %v", err)
		}
	}
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("third Close: %v", err)
	}
	if got := len(splitLines(out.String())); got != 50 {
		t.Fatalf("got %d lines after Close, want 50", got)
	}
}

func TestAsyncWriter_WriteAfterCloseGoesDirect(t *testing.T) {
	out := &syncBuffer{}
	aw := obs.NewAsyncWriter(out, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	mustWrite(t, aw, []byte("queued 1\n"))
	mustWrite(t, aw, []byte("queued 2\n"))
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mustWrite(t, aw, []byte("late\n"))
	if got, want := out.String(), "queued 1\nqueued 2\nlate\n"; got != want {
		t.Fatalf("output right after the late Write = %q, want %q", got, want)
	}
}

func TestAsyncWriter_FullQueueDropsWholeLinesAndCounts(t *testing.T) {
	g := newGatedWriter(t)
	// Lines are 80 bytes: one fits under 128, a second does not (160 > 128).
	aw := obs.NewAsyncWriter(g, 128, 0)
	line := infoLine(t, 80)
	mustWrite(t, aw, line) // the drain goroutine takes it and stalls
	waitEntered(t, g)
	mustWrite(t, aw, line) // fits: the queue is empty again
	for range 5 {
		mustWrite(t, aw, line) // dropped: 160 > 128
	}
	if got := aw.Dropped(); got != 5 {
		t.Fatalf("Dropped() = %d, want 5", got)
	}
	g.releaseAll()
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lines := splitLines(g.String())
	whole := 0
	for _, l := range lines {
		if l+"\n" == string(line) {
			whole++
		} else if !strings.Contains(l, "log: lines dropped") {
			t.Fatalf("unexpected line (a fragment?): %q", l)
		}
	}
	if whole != 2 {
		t.Fatalf("got %d whole data lines, want 2 (stalled + fitted): %q", whole, lines)
	}
}

func TestAsyncWriter_OversizedLineIntoEmptyQueueIsKept(t *testing.T) {
	out := &syncBuffer{}
	aw := obs.NewAsyncWriter(out, 16, 0)
	line := infoLine(t, 100)
	mustWrite(t, aw, line)
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := out.String(); got != string(line) {
		t.Fatalf("output = %q, want the oversized line", got)
	}
	if got := aw.Dropped(); got != 0 {
		t.Fatalf("Dropped() = %d, want 0", got)
	}
}

func TestAsyncWriter_DroppedDoesNotWaitOnStalledDirectWrite(t *testing.T) {
	g := newGatedWriter(t)
	aw := obs.NewAsyncWriter(g, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		_, _ = aw.Write([]byte("direct\n")) // holds the mutex, stalled in the output
	}()
	waitEntered(t, g)
	got := make(chan uint64, 1)
	go func() { got <- aw.Dropped() }()
	select {
	case n := <-got:
		if n != 0 {
			t.Fatalf("Dropped() = %d, want 0", n)
		}
	case <-time.After(time.Second):
		t.Fatal("Dropped() waited on a stalled direct write")
	}
	g.releaseAll()
	select {
	case <-wrote:
	case <-time.After(waitLimit):
		t.Fatal("the direct Write did not return after the output was released")
	}
}
