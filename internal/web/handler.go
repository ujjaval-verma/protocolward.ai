// SPDX-License-Identifier: Apache-2.0

package web

import (
	"embed"
	"encoding/json"
	"html/template"
	"net/http"
	"sync"
	"time"
)

//go:embed templates/index.html
var templatesFS embed.FS

var indexTmpl = template.Must(template.ParseFS(templatesFS, "templates/index.html"))

// indexView is the data shape rendered into templates/index.html.
type indexView struct {
	UptimeSeconds int64
	Decisions     []Decision
	Flags         []Flag
}

// Flag is one detector flag shown in the dashboard's Flags panel: a
// forwarded hostname whose behavioral assessment was non-benign. Flags are
// observations only — the query was answered normally (ADR-0006).
type Flag struct {
	Qname   string
	Client  string
	Score   float64
	Reasons []string
	At      time.Time
}

// flagRingCap bounds the Flags panel. 50 (twice the decisions ring) because
// flags are rarer and more important; a beaconing implant cycling DGA names
// still cannot grow memory past 50 × (qname ≤ 253 B + 3 short codes).
const flagRingCap = 50

// maxFlagReasons bounds the reason codes kept per flag, independent of what
// the recorder passes in. It deliberately duplicates the dataplane's constant
// of the same name (which caps what is sent) as defence in depth, because
// internal/web must not import internal/dataplane; change both together.
const maxFlagReasons = 3

// FlagLog holds the most recent detector flags in a fixed-capacity ring for
// the dashboard. It implements internal/dataplane.FlagRecorder. Safe for
// concurrent use. Construct via NewFlagLog. It lives beside the handler
// (not in store.go) only because of the slice's production-file cap.
type FlagLog struct {
	mu   sync.Mutex
	ring [flagRingCap]Flag
	head int  // index of NEXT write
	full bool // true once head has wrapped at least once
}

// NewFlagLog returns an empty FlagLog.
func NewFlagLog() *FlagLog { return &FlagLog{} }

// RecordFlag stores a flag stamped with time.Now(), overwriting the oldest
// once the ring is full. reasonCodes is copied and truncated to
// maxFlagReasons so the caller's slice is never retained. A nil *FlagLog is
// a no-op.
func (l *FlagLog) RecordFlag(qname, client string, score float64, reasonCodes []string) {
	if l == nil {
		return
	}
	n := min(len(reasonCodes), maxFlagReasons)
	codes := make([]string, n)
	copy(codes, reasonCodes[:n])
	f := Flag{Qname: qname, Client: client, Score: score, Reasons: codes, At: time.Now()}

	l.mu.Lock()
	l.ring[l.head] = f
	l.head = (l.head + 1) % flagRingCap
	if l.head == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// Snapshot returns the flags newest-first, or nil when there are none. A
// nil *FlagLog returns nil so HandlerWithFlags(store, nil) renders the
// empty state.
func (l *FlagLog) Snapshot() []Flag {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.head
	if l.full {
		n = flagRingCap
	}
	if n == 0 {
		return nil
	}
	out := make([]Flag, n)
	for i := 0; i < n; i++ {
		f := l.ring[(l.head-1-i+flagRingCap)%flagRingCap]
		// Deep-copy: Reasons is ring-owned; callers must not alias it.
		f.Reasons = append([]string(nil), f.Reasons...)
		out[i] = f
	}
	return out
}

// healthzResponse is the JSON shape of GET /healthz.
type healthzResponse struct {
	Status        string               `json:"status"`
	UptimeSeconds int64                `json:"uptime_seconds"`
	LastDecision  *healthzLastDecision `json:"last_decision"`
	// ClassifyDropped is the running count of classifications that did not
	// run. A counter, not a health signal: Status stays ok.
	ClassifyDropped uint64 `json:"classify_dropped"`
	// LogDropped is the number of lines the async stdout log writer dropped
	// since start. A counter, not a health signal: Status stays ok. A count,
	// not flow data (invariant 4).
	LogDropped uint64 `json:"log_dropped"`
	// Classifier is "none", "ok" or "unavailable"; see Options.Classifier.
	// Status stays ok whatever it says.
	Classifier string `json:"classifier"`
	// DNSAddr is the address the DNS listeners bound, as host:port. It is
	// "" until the DNS listeners announced they were ready; a non-empty
	// value is the bound address, is never cleared, and does not prove the
	// listeners are serving now. Always present, and not a health signal:
	// Status stays ok. It is the device's own bind address, not flow data
	// (invariant 4): no name looked up, no answer, no timing.
	DNSAddr string `json:"dns_addr"`
}

type healthzLastDecision struct {
	Qname        string    `json:"qname"`
	Action       string    `json:"action"`
	MatchedLabel string    `json:"matched_label,omitempty"`
	At           time.Time `json:"at"`
}

// Handler returns the dashboard handler without a flag source; the Flags
// panel renders its empty state. Equivalent to HandlerWithFlags(store, nil).
// It exists for flag-less callers and tests; production wiring
// (cmd/ward serve) uses HandlerWithOptions.
func Handler(store *Store) http.Handler { return HandlerWithFlags(store, nil) }

// HandlerWithFlags returns the dashboard handler with a flag source and no
// other options. Equivalent to HandlerWithOptions(store, Options{Flags: flags}).
func HandlerWithFlags(store *Store, flags *FlagLog) http.Handler {
	return HandlerWithOptions(store, Options{Flags: flags})
}

// Options are the optional sources HandlerWithOptions reads.
type Options struct {
	// Flags feeds the dashboard's Flags panel. nil renders the empty state.
	Flags *FlagLog
	// ClassifyDropped reports the running count of classifications that
	// did not run, for /healthz classify_dropped. nil reports 0. A func,
	// not an interface or a type from internal/dataplane, because
	// internal/web must not import internal/dataplane.
	ClassifyDropped func() uint64
	// LogDropped reports the number of log lines the async stdout writer
	// dropped since start, for /healthz log_dropped. nil reports 0. A func,
	// so internal/web does not import internal/obs. It must not block
	// (obs.AsyncWriter.Dropped is an atomic load). It should stay 0. If it
	// grows: for bursts of queries, raise log_buffer in ward.yaml or set
	// log_level: warn; if it grows steadily, check the process reading
	// ward's stdout. Dropped lines are not recoverable.
	LogDropped func() uint64
	// Classifier reports the slow-path classifier's state for /healthz
	// classifier: "none" (not configured), "ok", or "unavailable" (the
	// model failed to start or was reported unavailable; classification is
	// off until ward restarts). nil reports "none". Like ClassifyDropped, not a health
	// signal: Status stays ok, because answers are unaffected.
	Classifier func() string
	// DNSAddr reports the bound DNS address for /healthz dns_addr. nil
	// reports "". A func, like ClassifyDropped, because internal/web must
	// not import internal/dataplane. It is read on each request, since the
	// address is unknown until the DNS listeners start. Unlike the
	// "dns: listening" and port-0 WARN log lines, the field is reported at
	// every log_level.
	DNSAddr func() string
}

// HandlerWithOptions returns an http.Handler exposing the dashboard surface:
//   - GET /        — server-rendered HTML dashboard (flags panel, decisions table, uptime)
//   - GET /healthz — JSON health probe (last decision summary, uptime, classify_dropped, log_dropped, classifier, dns_addr)
//
// Both routes read from the supplied Store; the Flags panel reads from
// opts.Flags (nil allowed). The server is expected to bind 127.0.0.1 only
// (see the Store package comment for the invariant 4 reasoning); no
// authentication is performed. All values reach HTML via html/template
// contextual escaping — qnames are attacker-influenced.
func HandlerWithOptions(store *Store, opts Options) http.Handler {
	flags := opts.Flags
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("method not allowed\n"))
			return
		}
		view := indexView{
			UptimeSeconds: int64(time.Since(store.StartedAt()).Seconds()),
			Decisions:     store.SnapshotAll(),
			Flags:         flags.Snapshot(),
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = indexTmpl.Execute(w, view)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":       "method not allowed",
				"remediation": "use GET",
			})
			return
		}
		resp := healthzResponse{
			Status:        "ok",
			UptimeSeconds: int64(time.Since(store.StartedAt()).Seconds()),
		}
		if opts.ClassifyDropped != nil {
			resp.ClassifyDropped = opts.ClassifyDropped()
		}
		if opts.LogDropped != nil {
			resp.LogDropped = opts.LogDropped()
		}
		resp.Classifier = "none"
		if opts.Classifier != nil {
			resp.Classifier = opts.Classifier()
		}
		if opts.DNSAddr != nil {
			resp.DNSAddr = opts.DNSAddr()
		}
		if d, ok := store.Snapshot(); ok {
			resp.LastDecision = &healthzLastDecision{
				Qname:        d.Qname,
				Action:       d.Action,
				MatchedLabel: d.MatchedLabel,
				At:           d.At,
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}
