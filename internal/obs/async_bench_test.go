// SPDX-License-Identifier: Apache-2.0

package obs_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"

	"protocolward.ai/ward/internal/obs"
)

// BenchmarkQueryLogLine measures what one dataplane `query` line costs the
// goroutine that logs it, through the production chain into a real file
// descriptor: /dev/null, and a pipe drained by a reader goroutine (the
// journald or docker shape).
//
//   - The sync_* rows are a JSONHandler straight on an *os.File: the wiring
//     before the async writer (the "before").
//   - The async_* rows put obs.AsyncWriter between the handler and the file:
//     ward serve's wiring (the "after").
//
// It measures latency on the logging goroutine, not CPU: in the async rows
// the drain goroutine still pays for the write. An async row with
// drops/op > 0 dropped lines and is invalid evidence; rerun it.
// BenchmarkHandleQuery cannot show this change, because it logs to
// io.Discard.
func BenchmarkQueryLogLine(b *testing.B) {
	for _, tc := range []struct {
		name  string
		open  func(*testing.B) *os.File
		async bool
	}{
		{"sync_devnull", openDevNull, false},
		{"async_devnull", openDevNull, true},
		{"sync_pipe", openDrainedPipe, false},
		{"async_pipe", openDrainedPipe, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			f := tc.open(b)
			if !tc.async {
				logQueryLines(b, f)
				return
			}
			aw := obs.NewAsyncWriter(f, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
			logQueryLines(b, aw)
			b.StopTimer()
			if err := aw.Close(context.Background()); err != nil {
				b.Fatalf("Close: %v", err)
			}
			b.ReportMetric(float64(aw.Dropped())/float64(b.N), "drops/op")
		})
	}
}

// logQueryLines logs the exact record forwardUpstream writes, once per
// iteration, through obs.NewLogger on w.
func logQueryLines(b *testing.B, w io.Writer) {
	b.Helper()
	logger := obs.NewLogger("info", w)
	b.ReportAllocs()
	for b.Loop() {
		logQueryRecord(logger)
	}
}

// logQueryRecord logs the exact `query` record forwardUpstream writes.
func logQueryRecord(logger *slog.Logger) {
	logger.Info("query",
		"qname", "nothere.unlisted.org",
		"qtype", "A",
		"upstream", "1.1.1.1:853",
		"rtt_ms", int64(12),
		"rcode", "NOERROR",
		"src", "192.168.1.20:53124")
}

// BenchmarkAsyncWriterBurst measures where the default queue starts to drop
// when n goroutines each log a `query` line, wait for a round trip through a
// responder goroutine, and log again, into a drained pipe (a live output).
// It reports drops/burst and drop_pct (drops as a percentage of the 2n lines
// logged). Run it with -cpu 1 and -cpu 4. The drop rates depend on
// scheduling, so it is evidence for sizing log_buffer, not a gate.
func BenchmarkAsyncWriterBurst(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000, 8000} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			f := openDrainedPipe(b)
			var drops uint64
			for b.Loop() {
				// A fresh writer per burst, closed (drained) off the clock,
				// so each burst starts from an empty queue instead of the
				// previous burst's backlog.
				aw := obs.NewAsyncWriter(f, obs.DefaultAsyncBufferBytes, obs.DefaultAsyncReserveBytes)
				runRoundTripBurst(obs.NewLogger("info", aw), n)
				b.StopTimer()
				if err := aw.Close(context.Background()); err != nil {
					b.Fatalf("Close: %v", err)
				}
				drops += aw.Dropped()
				b.StartTimer()
			}
			b.StopTimer()
			b.ReportMetric(float64(drops)/float64(b.N), "drops/burst")
			b.ReportMetric(100*float64(drops)/float64(2*n*b.N), "drop_pct")
		})
	}
}

// runRoundTripBurst starts n goroutines that each log a `query` record, send
// a reply channel to a responder and wait on it, then log again. The
// responder readying each requester is what pushes the drain goroutine to
// the back of the run queue. The responder lives for one burst: req is
// closed after every goroutine is done, so its loop exits.
func runRoundTripBurst(logger *slog.Logger, n int) {
	req := make(chan chan struct{})
	responderDone := make(chan struct{})
	go func() {
		defer close(responderDone)
		for reply := range req {
			close(reply)
		}
	}()
	var wg sync.WaitGroup
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			logQueryRecord(logger)
			reply := make(chan struct{})
			req <- reply
			<-reply
			logQueryRecord(logger)
		}()
	}
	wg.Wait()
	close(req)
	<-responderDone
}

func openDevNull(b *testing.B) *os.File {
	b.Helper()
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		b.Fatalf("open %s: %v", os.DevNull, err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f
}

// openDrainedPipe returns the write end of a pipe whose read end a goroutine
// copies to io.Discard.
func openDrainedPipe(b *testing.B) *os.File {
	b.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		b.Fatalf("pipe: %v", err)
	}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(io.Discard, r)
	}()
	b.Cleanup(func() {
		_ = w.Close()
		<-copied
		_ = r.Close()
	})
	return w
}
