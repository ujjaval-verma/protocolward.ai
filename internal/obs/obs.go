// SPDX-License-Identifier: Apache-2.0

// Package obs bootstraps structured logging for ward: the JSON logger, the
// bounded asynchronous writer that keeps stdout writes off the request path
// (AsyncWriter), test log capture, and an extension seam for future
// metrics/tracing.
package obs

import (
	"io"
	"log/slog"
)

// NewLogger creates a JSON slog.Logger writing to w at the given level.
// Unknown level strings default to INFO. ward serve passes an AsyncWriter on
// stdout. This function does NOT replace slog.Default(); callers do that
// explicitly so the replacement is visible.
func NewLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "info":
		l = slog.LevelInfo
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}

// MetricsSeam is the documented extension point for a future /metrics exporter.
// When Prometheus support lands, add a prometheus.Handler here and wire it
// into the serve lifecycle. No other file needs to change.
//
// EXT: compose additional slog.Handler entries here (e.g. OTEL span exporter,
// Prometheus counter handler) before returning from NewLogger.
//
// For now it is intentionally empty; the symbol exists to make the seam
// grep-able in code review.
type MetricsSeam struct{}
