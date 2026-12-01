// SPDX-License-Identifier: Apache-2.0

package obs_test

import (
	"context"
	"io"
	"os"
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
		logger.Info("query",
			"qname", "nothere.unlisted.org",
			"qtype", "A",
			"upstream", "1.1.1.1:853",
			"rtt_ms", int64(12),
			"rcode", "NOERROR",
			"src", "192.168.1.20:53124")
	}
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
