// SPDX-License-Identifier: Apache-2.0

package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

// letOneThrough waits for the next Write to start, then lets it finish.
func letOneThrough(t *testing.T, g *gatedWriter) {
	t.Helper()
	waitEntered(t, g)
	g.tokens <- struct{}{}
}

// failOnceWriter stores half of its first Write and returns a short-write
// error; later writes succeed. It keeps each call's bytes.
type failOnceWriter struct {
	mu     sync.Mutex
	writes [][]byte
}

func (f *failOnceWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writes) == 0 {
		f.writes = append(f.writes, bytes.Clone(p[:len(p)/2]))
		return len(p) / 2, io.ErrShortWrite
	}
	f.writes = append(f.writes, bytes.Clone(p))
	return len(p), nil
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
		} else if !strings.Contains(l, `"msg":"log: lines dropped`) {
			t.Fatalf("unexpected line (a fragment?): %q", l)
		}
	}
	if whole != 2 {
		t.Fatalf("got %d whole data lines, want 2 (stalled + fitted): %q", whole, lines)
	}
	reports := dropReports(t, g.String())
	if len(reports) != 1 {
		t.Fatalf("got %d drop reports, want exactly 1: %q", len(reports), lines)
	}
	checkReport(t, reports[0], 5, 5)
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

const dropReportMsg = "log: lines dropped; log output fell behind"

// dropReports decodes every drop report line in the output.
func dropReports(t *testing.T, out string) []map[string]any {
	t.Helper()
	lines := splitLines(out)
	reports := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		if !strings.Contains(l, `"msg":"log: lines dropped`) {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("drop report is not JSON: %q: %v", l, err)
		}
		reports = append(reports, rec)
	}
	return reports
}

func checkReport(t *testing.T, rec map[string]any, dropped, total float64) {
	t.Helper()
	if rec["level"] != "ERROR" || rec["msg"] != dropReportMsg {
		t.Errorf("report level/msg = %v/%v, want ERROR/%q", rec["level"], rec["msg"], dropReportMsg)
	}
	if rec["dropped"] != dropped || rec["dropped_total"] != total {
		t.Errorf("report dropped=%v dropped_total=%v, want %v and %v",
			rec["dropped"], rec["dropped_total"], dropped, total)
	}
	rem, _ := rec["remediation"].(string)
	for _, want := range []string{"log_level: warn", "not recoverable", "burst of queries", "slow or stopped stdout reader", "log_buffer", "log_dropped", "N x 512 bytes", "/healthz"} {
		if !strings.Contains(rem, want) {
			t.Errorf("remediation = %q, want it to contain %q (both causes, the fixes, and that lines are not recoverable)", rem, want)
		}
	}
	// The sizing figures are the only numbers allowed. Anything else left
	// over is a fixed line or query count, which is only right at the
	// default log_buffer.
	rest := rem
	for _, sizing := range []string{"512 bytes", "16MiB", "1MiB"} {
		rest = strings.ReplaceAll(rest, sizing, "")
	}
	if digit := regexp.MustCompile(`\d`).FindString(rest); digit != "" {
		t.Errorf("remediation = %q, must not carry a fixed line or query count (found digit %q after removing the sizing figures)", rem, digit)
	}
}

func TestAsyncWriter_ReportsEachBurstOfDrops(t *testing.T) {
	g := newGatedWriter(t)
	aw := obs.NewAsyncWriter(g, 128, 0)
	line := infoLine(t, 80)
	burst := func(dropped int) {
		mustWrite(t, aw, line) // fits: the queue is empty
		for range dropped {
			mustWrite(t, aw, line) // dropped: 160 > 128
		}
	}
	mustWrite(t, aw, line) // A: the drain goroutine takes it and stalls
	waitEntered(t, g)
	burst(3)
	g.tokens <- struct{}{} // A is written
	letOneThrough(t, g)    // the fitted line
	letOneThrough(t, g)    // report 1
	mustWrite(t, aw, line) // B: a new stall, after report 1 was written
	waitEntered(t, g)
	reports := dropReports(t, g.String())
	if len(reports) != 1 {
		t.Fatalf("got %d reports after burst 1, want 1", len(reports))
	}
	checkReport(t, reports[0], 3, 3)

	burst(2)
	g.tokens <- struct{}{} // B is written
	letOneThrough(t, g)    // the fitted line
	letOneThrough(t, g)    // report 2
	g.releaseAll()
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reports = dropReports(t, g.String())
	if len(reports) != 2 {
		t.Fatalf("got %d reports, want 2 (Close has nothing left to report)", len(reports))
	}
	checkReport(t, reports[1], 2, 5)
	if got := aw.Dropped(); got != 5 {
		t.Fatalf("Dropped() = %d, want 5", got)
	}
}

func TestAsyncWriter_WarnKeptWhenSameSizeInfoDropped(t *testing.T) {
	g := newGatedWriter(t)
	// INFO limit 256, WARN/ERROR limit 256+192 = 448; every line is 64 bytes.
	aw := obs.NewAsyncWriter(g, 256, 192)
	info, warn := levelLine(t, "INFO", 64), levelLine(t, "WARN", 64)
	errLine, warn2 := levelLine(t, "ERROR", 64), levelLine(t, "WARN+2", 64)
	mustWrite(t, aw, info) // the drain goroutine takes it and stalls
	waitEntered(t, g)
	for range 4 {
		mustWrite(t, aw, info) // queued: up to 256
	}
	mustWrite(t, aw, info) // 320 > 256: dropped
	if got := aw.Dropped(); got != 1 {
		t.Fatalf("Dropped() after the fifth INFO line = %d, want 1", got)
	}
	mustWrite(t, aw, warn)    // 320 <= 448: kept
	mustWrite(t, aw, errLine) // 384 <= 448: kept
	mustWrite(t, aw, warn2)   // 448 <= 448: kept
	mustWrite(t, aw, warn)    // 512 > 448: dropped, the reserve is full
	if got := aw.Dropped(); got != 2 {
		t.Fatalf("Dropped() after the reserve filled = %d, want 2", got)
	}
	g.releaseAll()
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lines := splitLines(g.String())
	want := []string{}
	for range 5 {
		want = append(want, string(info))
	}
	want = append(want, string(warn), string(errLine), string(warn2))
	if len(lines) != len(want)+1 {
		t.Fatalf("got %d lines, want %d data lines and one report: %q", len(lines), len(want), lines)
	}
	for i, w := range want {
		if lines[i]+"\n" != w {
			t.Fatalf("line %d = %q, want %q", i, lines[i], w)
		}
	}
	reports := dropReports(t, lines[len(want)])
	if len(reports) != 1 || reports[0]["dropped"] != float64(2) {
		t.Fatalf("last line = %q, want a report with dropped=2", lines[len(want)])
	}
}

// TestAsyncWriter_LevelFieldFormatPinned is a format guard, not a red test:
// it passes on the toolchain this was written for. The async writer's
// WARN/ERROR reserve finds "level":"…" within the first 96 bytes of the
// line, so a Go release that changes the JSONHandler layout must fail here,
// not silently in production.
func TestAsyncWriter_LevelFieldFormatPinned(t *testing.T) {
	prefix := regexp.MustCompile(`^\{"time":"[^"]+","level":"(DEBUG|INFO|WARN|ERROR)"`)
	var buf bytes.Buffer
	logger := obs.NewLogger("debug", &buf)
	for _, lvl := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		buf.Reset()
		logger.Log(context.Background(), lvl, "m", "k", "v")
		line := buf.String()
		if !prefix.MatchString(line) {
			t.Fatalf("%s line %q does not start with the pinned time/level layout", lvl, line)
		}
		if end := strings.Index(line, `"level":"`) + len(`"level":"`); end > 96 {
			t.Fatalf(`%s line: "level":" ends at byte %d, past the writer's 96-byte scan`, lvl, end)
		}
	}
}

func TestAsyncWriter_FailedWriteCountsLostBytes(t *testing.T) {
	fw := &failOnceWriter{}
	aw := obs.NewAsyncWriter(fw, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	line := infoLine(t, 101)
	lost := len(line) - len(line)/2
	mustWrite(t, aw, line)
	err := closeWithin(t, aw, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d bytes", lost)) ||
		!strings.Contains(err.Error(), "write error") {
		t.Fatalf("Close = %v, want an error naming %d bytes and a write error", err, lost)
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if len(fw.writes) != 2 {
		t.Fatalf("output saw %d writes, want 2 (the short batch, not retried, then the report)", len(fw.writes))
	}
	reports := dropReports(t, string(fw.writes[1]))
	if len(reports) != 1 || reports[0]["lost_bytes"] != float64(lost) || reports[0]["level"] != "ERROR" {
		t.Fatalf("second write = %q, want an ERROR report with lost_bytes=%d", fw.writes[1], lost)
	}
}

func TestAsyncWriter_CloseTimeoutNamesUnwrittenBytesAndRemediation(t *testing.T) {
	g := newGatedWriter(t)
	// Lines are 80 bytes: one fits under 128, a second does not.
	aw := obs.NewAsyncWriter(g, 128, 0)
	line := infoLine(t, 80)
	mustWrite(t, aw, line) // the drain goroutine takes it and stalls
	waitEntered(t, g)
	mustWrite(t, aw, line) // fits: queued behind the stalled write
	for range 3 {
		mustWrite(t, aw, line) // dropped: 160 > 128, and never reported
	}
	err := closeWithin(t, aw, 50*time.Millisecond)
	if err == nil {
		t.Fatal("Close with a stalled output returned nil, want a timeout error")
	}
	for _, want := range []string{
		fmt.Sprintf("%d bytes", 2*len(line)), "stdout", "stopped reading",
		"3 log lines were dropped", "3 since start",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("timeout error %q does not contain %q", err, want)
		}
	}
	g.releaseAll()
	// Close returns nil only after the drain goroutine has exited: no leak.
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close after the output unblocked: %v", err)
	}
}

// A repeat Close whose ctx is already done must not report a timeout once the
// drain has finished: select would otherwise pick the ctx arm at random.
func TestAsyncWriter_RepeatCloseWithCancelledCtxAfterDoneIsNil(t *testing.T) {
	out := &syncBuffer{}
	aw := obs.NewAsyncWriter(out, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
	mustWrite(t, aw, []byte("line\n"))
	if err := closeWithin(t, aw, 2*time.Second); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := range 200 {
		if err := aw.Close(ctx); err != nil {
			t.Fatalf("repeat Close #%d with a cancelled ctx after the drain finished = %v, want nil", i, err)
		}
	}
}

// Writers racing Close must lose nothing and keep each goroutine's order: a
// direct write must never overtake a queued line. Each writer logs until Close
// has returned, so writes land before, during and after the switch to direct.
func TestAsyncWriter_ConcurrentWritesRacingCloseStayWholeAndOrdered(t *testing.T) {
	// The output is gated, so the queue is non-empty when Close starts.
	out := newGatedWriter(t)
	aw := obs.NewAsyncWriter(out, 256<<20, obs.DefaultAsyncReserveBytes)
	logger := slog.New(slog.NewJSONHandler(aw, nil))
	const goroutines = 8
	started := make(chan struct{}, goroutines)
	var closed atomic.Bool
	var counts [goroutines]int
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := 0; !closed.Load(); i++ {
				logger.Info("line", "g", g, "i", i)
				counts[g] = i + 1
				if i == 0 {
					started <- struct{}{}
				}
			}
		})
	}
	for range goroutines {
		<-started
	}
	waitEntered(t, out) // the drain goroutine is stalled in the output
	closeErr := make(chan error, 1)
	go func() { closeErr <- closeWithin(t, aw, 10*time.Second) }()
	out.releaseAll()
	err := <-closeErr
	closed.Store(true)
	wg.Wait()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := aw.Dropped(); got != 0 {
		t.Fatalf("Dropped() = %d, want 0 with a large queue", got)
	}
	want := 0
	for _, c := range counts {
		want += c
	}
	lines := splitLines(out.String())
	if len(lines) != want {
		t.Fatalf("got %d lines, want %d", len(lines), want)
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

// TestAsyncWriter_OneP_BurstOf1000ParkedGoroutinesDropsNothing pins the burst
// the default queue must absorb: with one P, 1000 goroutines that each log a
// `query` line, park, and log again (2000 lines) drop nothing.
//
// It is deterministic. The output is held during each burst (the drain is
// blocked inside the gated Write, holding the priming line), so the drain
// never runs and the whole burst queues: 2000 lines of about 200 bytes, about
// 0.4 MiB, against the 1 MiB default bound. The result does not depend on
// scheduling. It guards the default bound, the `query` line size and the
// queue's bound check. BenchmarkAsyncWriterBurst measures where drops begin
// with a live output.
func TestAsyncWriter_OneP_BurstOf1000ParkedGoroutinesDropsNothing(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	const n = 1000
	var rec bytes.Buffer
	logQueryRecord(obs.NewLogger("info", &rec))
	queued := 2 * n * rec.Len() // bytes the burst queues, against the bound
	for burst := range 3 {
		g := newGatedWriter(t)
		aw := obs.NewAsyncWriter(g, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
		logger := obs.NewLogger("info", aw)

		mustWrite(t, aw, infoLine(t, 64))
		waitEntered(t, g)

		runParkedBurst(logger, n)
		if d := aw.Dropped(); d != 0 {
			t.Errorf("burst %d: Dropped() = %d, want 0 (burst queues about %d bytes against a bound of %d)", burst, d, queued, obs.DefaultAsyncBufferBytes)
		}
		g.releaseAll()
		if err := closeWithin(t, aw, waitLimit); err != nil {
			t.Fatalf("burst %d: Close: %v", burst, err)
		}
		out := g.String()
		if got, want := len(splitLines(out)), 2*n+1; got != want {
			t.Errorf("burst %d: output has %d lines, want %d", burst, got, want)
		}
		if reports := dropReports(t, out); len(reports) != 0 {
			t.Errorf("burst %d: %d drop reports, want none", burst, len(reports))
		}
	}
}

// runParkedBurst starts n goroutines that each log a `query` record, park
// until every goroutine has logged once, then log again. It returns when all
// 2n lines have been written to logger.
func runParkedBurst(logger *slog.Logger, n int) {
	release := make(chan struct{})
	var logged, done sync.WaitGroup
	logged.Add(n)
	done.Add(n)
	for range n {
		go func() {
			defer done.Done()
			logQueryRecord(logger)
			logged.Done()
			<-release
			logQueryRecord(logger)
		}()
	}
	logged.Wait()
	close(release)
	done.Wait()
}
