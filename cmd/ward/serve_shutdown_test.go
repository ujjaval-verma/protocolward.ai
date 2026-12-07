// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"protocolward.ai/ward/internal/config"
	"protocolward.ai/ward/internal/dataplane"
	"protocolward.ai/ward/internal/upstream"
)

// blackHoleUpstream listens on a kernel-assigned loopback TCP port, accepts
// every connection and holds it without writing, so a DoT dial to it hangs in
// the handshake. accepted is closed on the first accepted connection; the
// loop keeps accepting (the upstream retries once on a fresh dial) until the
// listener closes. Cleanup closes the listener and the held connections and
// waits for the accept goroutine.
func blackHoleUpstream(t *testing.T) (addr string, accepted <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acc := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var conns []net.Conn
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			once.Do(func() { close(acc) })
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-loopDone
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return ln.Addr().String(), acc
}

// A second SIGINT while ward drains an in-flight query exits at once with
// code 130 and never reaches `ward serve: stopped`.
func TestServe_SecondSignalDuringDrain_Exits130(t *testing.T) {
	t.Parallel()
	upAddr, accepted := blackHoleUpstream(t)
	w := startWard(t, "upstreams:\n  - address: \""+upAddr+"\"\n    server_name: \"blackhole.test\"\n"+
		"timeouts:\n  dial: \"20s\"\n  query: \"20s\"\n  shutdown: \"20s\"\n")

	conn, err := net.Dial("udp", w.dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	packed, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(packed); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatalf("upstream never saw a connection; the query is not in flight\nlog:\n%s", w.out.String())
	}

	if err := w.proc.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if _, err := w.waitFor("ward serve: shutdown signal received; draining in-flight queries"); err != nil {
		t.Fatalf("%v", err)
	}
	select {
	case <-w.exited:
		t.Fatalf("ward exited (code %d) before the second signal\nlog:\n%s", w.exitCode, w.out.String())
	default:
	}
	if err := w.proc.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.exited:
	case <-time.After(5 * time.Second):
		t.Fatalf("ward did not exit within 5s of the second signal\nlog:\n%s", w.out.String())
	}
	if w.exitCode != 130 {
		t.Errorf("exit code = %d, want 130\nlog:\n%s", w.exitCode, w.out.String())
	}
	if m := w.scan("ward serve: stopped"); m != nil {
		t.Errorf("ward logged %q on the second-signal path; want an immediate exit\nlog:\n%s", "ward serve: stopped", w.out.String())
	}
}

// hatchRecorder records hatch side effects in order under a mutex. Its exit
// and Close methods stand in for os.Exit and the dashboard's Close.
type hatchRecorder struct {
	mu     sync.Mutex
	events []string
}

func (r *hatchRecorder) add(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *hatchRecorder) exit(code int) { r.add("exit " + strconv.Itoa(code)) }

func (r *hatchRecorder) Close() error {
	r.add("close")
	return nil
}

func (r *hatchRecorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

// fakeSignals is a signalNotifier whose 1-buffered channel the test owns.
// stopped is closed (once) when the hatch unsubscribes.
type fakeSignals struct {
	ch       chan os.Signal
	stopped  chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	calls    int
	onNotify func() // optional; runs inside notify
}

func newFakeSignals() *fakeSignals {
	return &fakeSignals{ch: make(chan os.Signal, 1), stopped: make(chan struct{})}
}

func (f *fakeSignals) notify() (<-chan os.Signal, func()) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.onNotify != nil {
		f.onNotify()
	}
	return f.ch, func() { f.stopOnce.Do(func() { close(f.stopped) }) }
}

func (f *fakeSignals) notifyCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// trySend delivers a signal without blocking: after disarm or expiry nothing
// reads the channel, so a blocking send could hang the test.
func (f *fakeSignals) trySend() {
	select {
	case f.ch <- os.Interrupt:
	default:
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: not closed within 5s", what)
	}
}

// hatchBudget is long enough that the timer branch is never ready alongside
// done or a signal; only the expiry subtest uses a short budget.
const hatchBudget = time.Minute

var closeThenExit = []string{"close", "exit 130"}

func TestExitHatch(t *testing.T) {
	t.Run("signal", func(t *testing.T) {
		sig, rec := newFakeSignals(), &hatchRecorder{}
		h := newExitHatch(sig.notify, rec.exit)
		h.arm(hatchBudget, rec)
		sig.ch <- os.Interrupt
		waitClosed(t, sig.stopped, "stopped after a signal")
		h.disarm()
		if got := rec.got(); !reflect.DeepEqual(got, closeThenExit) {
			t.Fatalf("events = %q, want %q", got, closeThenExit)
		}
	})
	t.Run("disarm without signal", func(t *testing.T) {
		sig, rec := newFakeSignals(), &hatchRecorder{}
		h := newExitHatch(sig.notify, rec.exit)
		h.arm(hatchBudget, rec)
		h.disarm()
		if !isClosed(sig.stopped) {
			t.Fatal("still subscribed when disarm returned")
		}
		sig.trySend()
		if got := rec.got(); len(got) != 0 {
			t.Fatalf("events = %q, want none", got)
		}
	})
	t.Run("expiry", func(t *testing.T) {
		sig, rec := newFakeSignals(), &hatchRecorder{}
		h := newExitHatch(sig.notify, rec.exit)
		h.arm(time.Millisecond, rec)
		waitClosed(t, sig.stopped, "stopped after the budget")
		sig.trySend()
		h.disarm()
		if got := rec.got(); len(got) != 0 {
			t.Fatalf("events = %q, want none after expiry", got)
		}
	})
	t.Run("pending", func(t *testing.T) {
		// The signal is buffered before arm, and disarm follows arm at once,
		// so the hatch goroutine's first select finds both done and the signal
		// ready. Without the re-check in the done case it drops the signal
		// about half the time.
		for i := range 50 {
			sig, rec := newFakeSignals(), &hatchRecorder{}
			sig.ch <- os.Interrupt
			h := newExitHatch(sig.notify, rec.exit)
			h.arm(hatchBudget, rec)
			h.disarm()
			if got := rec.got(); !reflect.DeepEqual(got, closeThenExit) {
				t.Fatalf("iteration %d: events = %q, want %q (a pending signal must fire at disarm)", i, got, closeThenExit)
			}
			if !isClosed(sig.stopped) {
				t.Fatalf("iteration %d: still subscribed when disarm returned", i)
			}
		}
	})
	t.Run("armed twice", func(t *testing.T) {
		sig, rec := newFakeSignals(), &hatchRecorder{}
		h := newExitHatch(sig.notify, rec.exit)
		h.arm(hatchBudget, rec)
		h.arm(hatchBudget, rec)
		if n := sig.notifyCalls(); n != 1 {
			t.Fatalf("notifier called %d times by two arms, want 1", n)
		}
		h.disarm()
		if !isClosed(sig.stopped) {
			t.Fatal("still subscribed after one disarm of a twice-armed hatch")
		}
		if got := rec.got(); len(got) != 0 {
			t.Fatalf("events = %q, want none", got)
		}
	})
	t.Run("unarmed and twice", func(t *testing.T) {
		sig, rec := newFakeSignals(), &hatchRecorder{}
		h := newExitHatch(sig.notify, rec.exit)
		h.disarm()
		if n := sig.notifyCalls(); n != 0 {
			t.Fatalf("notifier called %d times by disarm on an unarmed hatch, want 0", n)
		}
		h.arm(hatchBudget, rec)
		h.disarm()
		h.disarm()
		if got := rec.got(); len(got) != 0 {
			t.Fatalf("events = %q, want none", got)
		}
	})
}

// runServeWithHatch starts serveRun in-process with fake hatch seams, waits
// until both DNS listeners serve, cancels it and returns its result.
func runServeWithHatch(t *testing.T, sig *fakeSignals, rec *hatchRecorder) error {
	t.Helper()
	w := startInProcWard(t, "", serveOpts{notifySignals: sig.notify, exit: rec.exit})
	w.cancel()
	select {
	case <-w.exited:
		return w.runErr
	case <-time.After(5 * time.Second):
		t.Fatal("serveRun did not return within 5s of cancel")
		return nil
	}
}

func TestServeRun_SecondSignal_Exits130(t *testing.T) {
	sig, rec := newFakeSignals(), &hatchRecorder{}
	sig.ch <- os.Interrupt
	if err := runServeWithHatch(t, sig, rec); err != nil {
		t.Fatalf("serveRun = %v, want nil", err)
	}
	if got, want := rec.got(), []string{"exit 130"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("exit calls = %q, want %q", got, want)
	}
	if !isClosed(sig.stopped) {
		t.Fatal("hatch still subscribed after serveRun returned")
	}
	sig.trySend()
	if got := rec.got(); len(got) != 1 {
		t.Fatalf("exit calls after return = %q, want exactly one", got)
	}
}

func TestServeRun_Return_DisarmsHatch(t *testing.T) {
	sig, rec := newFakeSignals(), &hatchRecorder{}
	if err := runServeWithHatch(t, sig, rec); err != nil {
		t.Fatalf("serveRun = %v, want nil", err)
	}
	if !isClosed(sig.stopped) {
		t.Fatal("hatch still subscribed after serveRun returned")
	}
	sig.trySend()
	if got := rec.got(); len(got) != 0 {
		t.Fatalf("exit calls = %q, want none", got)
	}
}

// fakeDash is a recording dashServer. Close appends "close" to rec (shared
// with a hatch recorder when a test needs one order across both).
type fakeDash struct {
	rec         *hatchRecorder
	shutdownErr error

	mu        sync.Mutex
	shutdowns int
	deadline  time.Duration // time left on the last Shutdown context
	hasDL     bool
	ctxErr    error // Err() of the last Shutdown context
}

func newFakeDash(rec *hatchRecorder) *fakeDash { return &fakeDash{rec: rec} }

func (d *fakeDash) Close() error {
	d.rec.add("close")
	return nil
}

func (d *fakeDash) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.shutdowns++
	dl, ok := ctx.Deadline()
	d.deadline, d.hasDL = time.Until(dl), ok
	d.ctxErr = ctx.Err()
	return d.shutdownErr
}

func (d *fakeDash) shutdownCalls() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shutdowns
}

// newTestDataplane builds a real dataplane server on addr with one upstream
// that refuses connections. It is not served.
func newTestDataplane(t *testing.T, addr string) *dataplane.Server {
	t.Helper()
	up, err := upstream.New(upstream.Config{Address: "127.0.0.1:1", ServerName: "unreachable.test", DialTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dataplane.NewServer(dataplane.Config{ListenAddr: addr, Resolvers: []dataplane.Resolver{up}})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

// logLines decodes the captured slog JSON lines.
func logLines(t *testing.T, buf *safeBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := json.NewDecoder(strings.NewReader(buf.String()))
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("decode log: %v\nlog:\n%s", err, buf.String())
		}
		out = append(out, m)
	}
	return out
}

// logIndex returns the index of the first captured line whose msg is msg,
// or -1.
func logIndex(lines []map[string]any, msg string) int {
	for i, m := range lines {
		if m["msg"] == msg {
			return i
		}
	}
	return -1
}

const (
	msgShutdownReceived = "ward serve: shutdown signal received; draining in-flight queries"
	msgStopped          = "ward serve: stopped"
	msgListenerErr      = "ward serve: listener error during shutdown"
	msgNotStarted       = "ward serve: a DNS listener was not serving when shutdown ran (not started yet, or already stopped by another shutdown); every listener that was serving is stopped and drained"
)

// checkNotStartedLine checks the msgNotStarted record: DEBUG, an error
// naming both transports (neither was serving when that Shutdown ran) and a
// remediation.
func checkNotStartedLine(t *testing.T, line map[string]any) {
	t.Helper()
	if line["level"] != "DEBUG" {
		t.Errorf("%q level = %v, want DEBUG", msgNotStarted, line["level"])
	}
	errText, _ := line["error"].(string)
	for _, want := range []string{"dataplane shutdown (udp)", "dataplane shutdown (tcp)"} {
		if !strings.Contains(errText, want) {
			t.Errorf("%q error = %q, want it to contain %q", msgNotStarted, errText, want)
		}
	}
	if rem, _ := line["remediation"].(string); rem == "" {
		t.Errorf("%q remediation is empty, want it set (line %v)", msgNotStarted, line)
	}
}

// checkListenerErrLine asserts lines holds exactly one msgListenerErr record,
// at ERROR, with the wanted error and remediation, ahead of msgStopped, and
// that msgNotStarted (DEBUG) is still logged.
func checkListenerErrLine(t *testing.T, buf *safeBuffer, wantErr func(string) bool, wantRem string) {
	t.Helper()
	lines := logLines(t, buf)
	n := 0
	for _, m := range lines {
		if m["msg"] == msgListenerErr {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%q records = %d, want 1\nlog:\n%s", msgListenerErr, n, buf.String())
	}
	le, st := logIndex(lines, msgListenerErr), logIndex(lines, msgStopped)
	if st < 0 || le > st {
		t.Errorf("want %q before %q; got indices %d, %d\nlog:\n%s", msgListenerErr, msgStopped, le, st, buf.String())
	}
	line := lines[le]
	if line["level"] != "ERROR" {
		t.Errorf("%q level = %v, want ERROR", msgListenerErr, line["level"])
	}
	if e, _ := line["error"].(string); !wantErr(e) {
		t.Errorf("%q error = %q, not the wanted error", msgListenerErr, e)
	}
	rem, _ := line["remediation"].(string)
	if rem == "" || rem != wantRem {
		t.Errorf("%q remediation = %q, want non-empty %q", msgListenerErr, rem, wantRem)
	}
	if logIndex(lines, msgNotStarted) < 0 {
		t.Errorf("no %q line\nlog:\n%s", msgNotStarted, buf.String())
	}
}

func TestShutdownServe(t *testing.T) {
	const budget = 2 * time.Second
	run := func(t *testing.T, srv *dataplane.Server, dash *fakeDash, serveErr chan error, listenAddr string, fromFlag bool) time.Duration {
		t.Helper()
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			shutdownServe(context.Background(), srv, dash, serveErr, budget, listenAddr, fromFlag)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("shutdownServe did not return within 3s")
		}
		return time.Since(start)
	}
	t.Run("serve already returned", func(t *testing.T) {
		buf := captureSlog(t)
		dash := newFakeDash(&hatchRecorder{})
		serveErr := make(chan error, 1)
		serveErr <- nil
		if took := run(t, newTestDataplane(t, "127.0.0.1:0"), dash, serveErr, "127.0.0.1:0", false); took > 400*time.Millisecond {
			t.Errorf("shutdownServe took %s with serveErr ready, want <= 400ms", took)
		}
		if n := dash.shutdownCalls(); n != 1 {
			t.Fatalf("dashboard Shutdown calls = %d, want 1", n)
		}
		if !dash.hasDL || dash.deadline > time.Second {
			t.Errorf("dashboard Shutdown deadline = %s (set %v), want <= 1s away", dash.deadline, dash.hasDL)
		}
		lines := logLines(t, buf)
		ns, st := logIndex(lines, msgNotStarted), logIndex(lines, msgStopped)
		if ns < 0 || st < 0 || ns > st {
			t.Errorf("want %q then %q; got indices %d, %d\nlog:\n%s", msgNotStarted, msgStopped, ns, st, buf.String())
		}
		if ns >= 0 {
			checkNotStartedLine(t, lines[ns])
		}
		if i := logIndex(lines, "ward serve: shutdown error"); i >= 0 {
			t.Errorf("unexpected shutdown error line: %v", lines[i])
		}
		if i := logIndex(lines, msgListenerErr); i >= 0 {
			t.Errorf("unexpected %q line: %v", msgListenerErr, lines[i])
		}
	})
	t.Run("another shutdown already stopped the listeners", func(t *testing.T) {
		buf := captureSlog(t)
		srv := newTestDataplane(t, "127.0.0.1:0")
		serveErr := make(chan error, 1)
		go func() { serveErr <- srv.Serve(context.Background()) }()
		select {
		case <-srv.Listening():
		case err := <-serveErr:
			t.Fatalf("Serve returned before listening: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("server not listening within 2s")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("first Shutdown = %v; want nil", err)
		}
		dash := newFakeDash(&hatchRecorder{})
		run(t, srv, dash, serveErr, "127.0.0.1:0", false)
		lines := logLines(t, buf)
		ns, st := logIndex(lines, msgNotStarted), logIndex(lines, msgStopped)
		if ns < 0 || st < 0 || ns > st {
			t.Errorf("want %q then %q; got indices %d, %d\nlog:\n%s", msgNotStarted, msgStopped, ns, st, buf.String())
		}
		if ns >= 0 {
			checkNotStartedLine(t, lines[ns])
		}
		if i := logIndex(lines, "ward serve: shutdown error"); i >= 0 {
			t.Errorf("unexpected shutdown error line: %v", lines[i])
		}
		if i := logIndex(lines, msgListenerErr); i >= 0 {
			t.Errorf("unexpected %q line: %v", msgListenerErr, lines[i])
		}
	})
	t.Run("dashboard shutdown error", func(t *testing.T) {
		buf := captureSlog(t)
		dash := newFakeDash(&hatchRecorder{})
		dash.shutdownErr = errors.New("dash stuck")
		serveErr := make(chan error, 1)
		serveErr <- nil
		run(t, newTestDataplane(t, "127.0.0.1:0"), dash, serveErr, "127.0.0.1:0", false)
		lines := logLines(t, buf)
		i := logIndex(lines, "dashboard: shutdown error")
		if i < 0 {
			t.Fatalf("no dashboard: shutdown error line\nlog:\n%s", buf.String())
		}
		if lines[i]["level"] != "WARN" || lines[i]["error"] != "dash stuck" {
			t.Errorf("dashboard: shutdown error line = %v, want WARN with error %q", lines[i], "dash stuck")
		}
	})
	t.Run("serve still running", func(t *testing.T) {
		buf := captureSlog(t)
		dash := newFakeDash(&hatchRecorder{})
		if took := run(t, newTestDataplane(t, "127.0.0.1:0"), dash, make(chan error, 1), "127.0.0.1:0", false); took < 500*time.Millisecond {
			t.Errorf("shutdownServe took %s with serveErr empty, want the 500ms drain", took)
		}
		lines := logLines(t, buf)
		if logIndex(lines, msgStopped) < 0 {
			t.Errorf("no %q line\nlog:\n%s", msgStopped, buf.String())
		}
		if i := logIndex(lines, msgListenerErr); i >= 0 {
			t.Errorf("unexpected %q line: %v", msgListenerErr, lines[i])
		}
	})
	t.Run("listener error from serve is logged", func(t *testing.T) {
		for _, fromFlag := range []bool{false, true} {
			buf := captureSlog(t)
			held, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = held.Close() })
			addr := held.LocalAddr().String()
			srv := newTestDataplane(t, addr)
			serveRet := srv.Serve(context.Background())
			if serveRet == nil {
				t.Fatalf("fromFlag=%v: Serve on a held port returned nil, want a bind error", fromFlag)
			}
			serveErr := make(chan error, 1)
			serveErr <- serveRet
			run(t, srv, newFakeDash(&hatchRecorder{}), serveErr, addr, fromFlag)
			checkListenerErrLine(t, buf, func(e string) bool { return e == serveRet.Error() }, bindErrRemediationFor(serveRet, addr, fromFlag))
		}
	})
	t.Run("abort-path listener error is logged", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			fromFlag bool
			wantRem  string
		}{
			{"listen from ward.yaml", false, "a DNS listener failed while serving, not because ward was asked to stop; to serve DNS again, restart ward, and if the failure recurs, check that this host's network interface for listen in ward.yaml (127.0.0.1:0) is up and, if that sets a specific IP address, that the address is still assigned to this host"},
			{"listen from --listen-addr", true, "a DNS listener failed while serving, not because ward was asked to stop; to serve DNS again, restart ward, and if the failure recurs, check that this host's network interface for --listen-addr (127.0.0.1:0) is up and, if that sets a specific IP address, that the address is still assigned to this host"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				buf := captureSlog(t)
				injected := fmt.Errorf("dataplane: udp listener on 127.0.0.1:1 %w: boom", dataplane.ErrListenerStopped)
				serveErr := make(chan error, 1)
				serveErr <- injected
				run(t, newTestDataplane(t, "127.0.0.1:0"), newFakeDash(&hatchRecorder{}), serveErr, "127.0.0.1:0", tc.fromFlag)
				checkListenerErrLine(t, buf, func(e string) bool { return strings.Contains(e, "boom") }, tc.wantRem)
			})
		}
	})
}

// lateDoneCtx is an already-cancelled context whose Done pauses first, so the
// goroutine serveUntilStopped started has bound (and failed) before its select
// sees both the cancel and the listener error ready, even on one CPU.
type lateDoneCtx struct{ context.Context }

func (c lateDoneCtx) Done() <-chan struct{} {
	time.Sleep(20 * time.Millisecond)
	return c.Context.Done()
}

func TestServeUntilStopped(t *testing.T) {
	const budget = 2 * time.Second
	// run calls serveUntilStopped in a goroutine and returns its result. It
	// disarms the hatch only after the result arrived, so arm and disarm are
	// ordered by the channel handoff; on a timeout it fails without disarming.
	run := func(t *testing.T, ctx context.Context, srv *dataplane.Server, dash dashServer, hatch *exitHatch, cfg config.Config, fromFlag bool, started func()) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- serveUntilStopped(ctx, srv, dash, hatch, cfg, fromFlag) }()
		if started != nil {
			started()
		}
		select {
		case err := <-done:
			hatch.disarm()
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("serveUntilStopped did not return within 5s")
			return nil
		}
	}

	t.Run("listener exit", func(t *testing.T) {
		for _, tc := range []struct {
			fromFlag bool
			wantRem  string
		}{
			{false, "; stop the process using that port or change listen in ward.yaml"},
			{true, "; stop the process using that port or change --listen-addr"},
		} {
			captureSlog(t)
			held, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := held.LocalAddr().String()
			srv := newTestDataplane(t, addr)
			sig, rec := newFakeSignals(), &hatchRecorder{}
			dash := newFakeDash(rec)
			cfg := config.Config{Listen: addr, Timeouts: config.Timeouts{Shutdown: budget}}
			err = run(t, context.Background(), srv, dash, newExitHatch(sig.notify, rec.exit), cfg, tc.fromFlag, nil)
			_ = held.Close()
			se := asServeError(t, err, 1)
			if !strings.HasPrefix(se.Message, "listener error:") {
				t.Errorf("fromFlag=%v: Message = %q, want prefix %q", tc.fromFlag, se.Message, "listener error:")
			}
			if want := "port already in use at " + addr + tc.wantRem; se.Remediation != want {
				t.Errorf("fromFlag=%v: Remediation = %q, want %q", tc.fromFlag, se.Remediation, want)
			}
			if got := rec.got(); !reflect.DeepEqual(got, []string{"close"}) {
				t.Errorf("fromFlag=%v: events = %q, want the dashboard closed once", tc.fromFlag, got)
			}
			if n := sig.notifyCalls(); n != 0 {
				t.Errorf("fromFlag=%v: hatch armed %d times on the listener-exit path, want 0", tc.fromFlag, n)
			}
		}
	})

	t.Run("passes listen and fromFlag to shutdownServe", func(t *testing.T) {
		// A cancelled ctx races the listener's bind error; retry until the ctx path
		// wins and Serve's error is drained, the only run that logs cfg.Listen and fromFlag.
		base, cancel := context.WithCancel(context.Background())
		cancel()
		ctx := lateDoneCtx{base}
		for attempt := 0; attempt < 50; attempt++ {
			buf := captureSlog(t)
			held, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := held.LocalAddr().String()
			bindErr := newTestDataplane(t, addr).Serve(context.Background())
			if bindErr == nil {
				_ = held.Close()
				t.Fatal("Serve on a held port returned nil, want a bind error")
			}
			sig, rec := newFakeSignals(), &hatchRecorder{}
			cfg := config.Config{Listen: addr, Timeouts: config.Timeouts{Shutdown: budget}}
			err = run(t, ctx, newTestDataplane(t, addr), newFakeDash(rec), newExitHatch(sig.notify, rec.exit), cfg, true, nil)
			_ = held.Close()
			if err != nil || logIndex(logLines(t, buf), msgListenerErr) < 0 {
				// The listener error won the select, or Shutdown beat Serve's bind so
				// Serve returned nil without an error to log; retry.
				continue
			}
			checkListenerErrLine(t, buf, func(e string) bool { return e == bindErr.Error() }, bindErrRemediationFor(bindErr, addr, true))
			return
		}
		t.Fatal("serveUntilStopped took the listener-exit path on all 50 attempts")
	})

	// graceful runs the first-signal path; the returned recorder holds the
	// dashboard Close and exit calls in one order.
	graceful := func(t *testing.T, preload bool) (*hatchRecorder, *fakeDash) {
		t.Helper()
		buf := captureSlog(t)
		srv := newTestDataplane(t, "127.0.0.1:0")
		sig, rec := newFakeSignals(), &hatchRecorder{}
		if preload {
			sig.ch <- os.Interrupt
		}
		logAtArm := make(chan bool, 1)
		sig.onNotify = func() { logAtArm <- strings.Contains(buf.String(), msgShutdownReceived) }
		dash := newFakeDash(rec)
		cfg := config.Config{Listen: "127.0.0.1:0", Timeouts: config.Timeouts{Shutdown: budget}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err := run(t, ctx, srv, dash, newExitHatch(sig.notify, rec.exit), cfg, false, func() {
			deadline := time.Now().Add(5 * time.Second)
			for srv.Addr() == "" {
				if time.Now().After(deadline) {
					t.Fatal("dataplane not serving within 5s")
				}
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
		})
		if err != nil {
			t.Fatalf("serveUntilStopped = %v, want nil", err)
		}
		if n := sig.notifyCalls(); n != 1 {
			t.Fatalf("hatch armed %d times, want 1", n)
		}
		if <-logAtArm {
			t.Errorf("%q was logged before the hatch was armed", msgShutdownReceived)
		}
		lines := logLines(t, buf)
		rcv, st := logIndex(lines, msgShutdownReceived), logIndex(lines, msgStopped)
		if rcv < 0 || st < 0 || rcv > st {
			t.Fatalf("want %q then %q; got indices %d, %d\nlog:\n%s", msgShutdownReceived, msgStopped, rcv, st, buf.String())
		}
		if _, ok := lines[rcv]["shutdown_budget"]; !ok {
			t.Errorf("%q has no shutdown_budget field: %v", msgShutdownReceived, lines[rcv])
		}
		if n := dash.shutdownCalls(); n != 1 {
			t.Errorf("dashboard Shutdown calls = %d, want 1", n)
		}
		return rec, dash
	}

	t.Run("graceful", func(t *testing.T) {
		rec, _ := graceful(t, false)
		if got := rec.got(); len(got) != 0 {
			t.Errorf("events = %q, want none on the graceful path", got)
		}
	})
	t.Run("graceful with a pending second signal", func(t *testing.T) {
		// serveUntilStopped never calls dash.Close on the graceful path, so
		// "close" can only come from the hatch.
		rec, _ := graceful(t, true)
		if got := rec.got(); !reflect.DeepEqual(got, closeThenExit) {
			t.Errorf("events = %q, want %q", got, closeThenExit)
		}
	})
}

// The serve ctx is already cancelled when shutdownServe runs (the first
// signal). The shutdown steps must not inherit that cancellation: the
// dashboard gets its 1 s window and the dataplane drain its full budget.
func TestServeUntilStopped_ShutdownOutlivesCancelledCtx(t *testing.T) {
	buf := captureSlog(t)
	srv := newTestDataplane(t, "127.0.0.1:0")
	sig, rec := newFakeSignals(), &hatchRecorder{}
	hatch := newExitHatch(sig.notify, rec.exit)
	dash := newFakeDash(rec)
	cfg := config.Config{Listen: "127.0.0.1:0", Timeouts: config.Timeouts{Shutdown: 2 * time.Second}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- serveUntilStopped(ctx, srv, dash, hatch, cfg, false) }()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Addr() == "" {
		if time.Now().After(deadline) {
			t.Fatal("dataplane not serving within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()

	var err error
	select {
	case err = <-done:
		hatch.disarm()
	case <-time.After(5 * time.Second):
		t.Fatal("serveUntilStopped did not return within 5s")
	}
	if err != nil {
		t.Fatalf("serveUntilStopped = %v, want nil", err)
	}

	dash.mu.Lock()
	calls, ctxErr, dl, hasDL := dash.shutdowns, dash.ctxErr, dash.deadline, dash.hasDL
	dash.mu.Unlock()
	if calls != 1 {
		t.Fatalf("dashboard Shutdown calls = %d, want 1", calls)
	}
	if ctxErr != nil {
		t.Errorf("dashboard Shutdown ctx.Err() = %v, want nil (the serve ctx's cancellation leaked in)", ctxErr)
	}
	if !hasDL || dl <= 0 || dl > time.Second {
		t.Errorf("dashboard Shutdown deadline = %v (set=%v), want in (0, 1s]", dl, hasDL)
	}
	lines := logLines(t, buf)
	if i := logIndex(lines, "ward serve: shutdown drain budget elapsed; forcing close"); i >= 0 {
		t.Errorf("drain budget elapsed with a cancelled serve ctx: %v", lines[i])
	}
	if logIndex(lines, msgStopped) < 0 {
		t.Errorf("no %q line\nlog:\n%s", msgStopped, buf.String())
	}
}

// waitUntil polls ok every 5ms for up to 5s and fails the test, with the log
// captured so far, if it never holds.
func waitUntil(t *testing.T, logs *safeBuffer, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s not seen within 5s\nlog:\n%s", what, logs.String())
		}
	}
}

// A second signal that arrives while serveRun is reaping the model child
// still exits 130: the hatch is disarmed only after the reap. The child holds
// the reap open until the close grace kills it, so the signal lands inside it.
func TestServeRun_SignalDuringReap_Exits130(t *testing.T) {
	captureSlog(t) // registered first, so it is restored last
	logs := captureStdout(t)
	sig, rec := newFakeSignals(), &hatchRecorder{}
	// The child answers one request, records that it did, then ignores stdin
	// EOF's invitation to exit by sleeping until the close grace kills it. The
	// adapter starts the child on the first classification, so there is
	// nothing to reap until a query has been sent.
	started := filepath.Join(t.TempDir(), "started")
	script := `read -r _; echo '{"verdict":"benign"}'; : > "$1"; cat >/dev/null; exec sleep 30`
	// After captureStdout, so the logger serveRun installs writes into logs.
	w := startInProcWard(t, fmt.Sprintf("model:\n  command:\n    - /bin/sh\n    - -c\n    - %q\n    - sh\n    - %q\n", script, started),
		serveOpts{notifySignals: sig.notify, exit: rec.exit})
	// serveRun's own bounds (the Classify timeout and the close grace) end the
	// run on every path, so the deferred wait below never gives up: it reports
	// slowness once wardWaitBound (5s) passes, then still waits for serveRun to
	// exit, so the test cannot return while serveRun is running.
	// Budget, both within wardWaitBound (5s): after "ward serve: stopped" the
	// remaining work is dashSrv.Close (immediate), the classifier close
	// (model.DefaultCloseGrace 2s, then kill; the child execs sleep, so no
	// grandchild holds the pipes) and hatch.disarm, about 2.1s. The deferred
	// path (returned == false, after w.cancel()) adds all of shutdownServe:
	// dashboard Shutdown <= 1s, dataplane drain within timeouts.shutdown
	// (50ms here) and the Serve-return wait <= 500ms, about 3.6s. This assumes
	// no Classify is in flight (Adapter.Close can wait up to
	// DefaultReplyTimeout, 4s, for one); that only arises after a t.Fatal
	// before the child replied. On that in-flight-Classify path the deferred
	// total is about 7.5s: the wardWaitBound report fires at 5s, but the test
	// still waits for serveRun to exit.
	returned := false
	defer func() {
		w.cancel()
		if returned {
			return
		}
		select {
		case <-w.exited:
		case <-time.After(wardWaitBound):
			t.Error("serveRun did not return within wardWaitBound")
			<-w.exited
		}
	}()

	waitUntil(t, logs, "dns: listening", func() bool { return strings.Contains(logs.String(), "dns: listening") })
	c := &dns.Client{Timeout: 500 * time.Millisecond}
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	_, _, _ = c.Exchange(q, w.dnsAddr) // SERVFAIL (dead upstream); the classification still runs
	waitUntil(t, logs, "the model child's reply", func() bool { _, err := os.Stat(started); return err == nil })
	w.cancel()
	waitUntil(t, logs, "ward serve: stopped", func() bool { return strings.Contains(logs.String(), "ward serve: stopped") })
	if got := rec.got(); len(got) != 0 {
		t.Fatalf("events before the second signal = %q, want none", got)
	}
	sig.trySend()
	select {
	case <-w.exited:
		returned = true
		if err := w.runErr; err != nil {
			t.Fatalf("serveRun = %v, want nil", err)
		}
	case <-time.After(wardWaitBound):
		t.Fatal("serveRun did not return within wardWaitBound")
	}
	// The injected exit returns, so serveRun runs on; disarm then waits for
	// the hatch goroutine, so by now the exit has been recorded.
	if got, want := rec.got(), []string{"exit 130"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("exit calls = %q, want %q (a second signal during the reap must exit 130)", got, want)
	}
	if !isClosed(sig.stopped) {
		t.Fatal("hatch still subscribed after serveRun returned")
	}
}

// captureStdout redirects os.Stdout into the returned buffer until cleanup.
// serveRun installs a logger that writes to os.Stdout, so this is how an
// in-process test reads its log lines. Only non-parallel tests may use it.
func captureStdout(t *testing.T) *safeBuffer {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	buf := &safeBuffer{}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(buf, r)
	}()
	prev := os.Stdout
	os.Stdout = w
	t.Cleanup(func() {
		os.Stdout = prev
		_ = w.Close()
		<-copied
		_ = r.Close()
	})
	return buf
}

// stalledStdout swaps os.Stdout for the write end of a pipe that is full and
// that nobody reads, the shape of a stalled journald or docker log reader.
// resume (idempotent) starts copying the pipe into out. Cleanup resumes,
// restores os.Stdout and closes both ends. Only non-parallel tests may use
// it.
func stalledStdout(t *testing.T) (out *safeBuffer, resume func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out = &safeBuffer{}
	copied := make(chan struct{})
	var once sync.Once
	resume = func() {
		once.Do(func() {
			go func() {
				defer close(copied)
				_, _ = io.Copy(out, r)
			}()
		})
	}
	prev := os.Stdout
	t.Cleanup(func() {
		resume()
		os.Stdout = prev
		_ = w.Close()
		<-copied
		_ = r.Close()
	})
	fillPipe(t, w)
	os.Stdout = w
	return out, resume
}

// fillPipe writes newline-terminated filler into w until a write times out:
// 4 KiB chunks first, then single bytes, because a pipe takes a write of up
// to PIPE_BUF bytes only whole.
func fillPipe(t *testing.T, w *os.File) {
	t.Helper()
	const maxFill = 4 << 20
	chunk := []byte(strings.Repeat(strings.Repeat("f", 63)+"\n", 64))
	total := 0
	for _, p := range [][]byte{chunk, []byte("\n")} {
		for {
			if total > maxFill {
				t.Fatalf("wrote %d bytes into a pipe nobody reads without it filling", total)
			}
			if err := w.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatalf("pipe write deadline: %v", err)
			}
			n, err := w.Write(p)
			total += n
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				t.Fatalf("filling the pipe: %v", err)
			}
		}
	}
	if err := w.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("pipe write deadline: %v", err)
	}
}

// TestServeRun_StalledStdoutDoesNotStallDNS: with stdout a full pipe nobody
// reads, ward serve still starts and answers a query. Once the reader
// resumes and ward stops, every line is on stdout, including that query's
// upstream-failure line and "ward serve: stopped".
func TestServeRun_StalledStdoutDoesNotStallDNS(t *testing.T) {
	out, resume := stalledStdout(t)
	w := startInProcWard(t, "", serveOpts{})
	q := new(dns.Msg)
	q.SetQuestion("stalled.example.test.", dns.TypeA)
	c := &dns.Client{Timeout: 2 * time.Second}
	if _, _, err := c.Exchange(q, w.dnsAddr); err != nil {
		t.Fatalf("query with stdout stalled: %v", err)
	}
	resume()
	w.stop(t)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), `"msg":"ward serve: stopped"`) {
		if time.Now().After(deadline) {
			t.Fatalf("no \"ward serve: stopped\" line on stdout within 5s; got:\n%s", stdoutTail(out.String()))
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := out.String()
	for _, want := range []string{`"msg":"all upstream resolvers failed"`, `"qname":"stalled.example.test"`} {
		if !strings.Contains(got, want) {
			t.Errorf("stdout has no %s; got:\n%s", want, stdoutTail(got))
		}
	}
	if strings.Contains(got, "log: lines dropped") {
		t.Errorf("stdout reports dropped lines; got:\n%s", stdoutTail(got))
	}
}

// stdoutTail returns the end of s, without the pipe filler, for failure messages.
func stdoutTail(s string) string {
	if i := strings.LastIndex(s, "ffff\n"); i >= 0 {
		s = s[i+len("ffff\n"):]
	}
	const keep = 4096
	if len(s) > keep {
		return s[len(s)-keep:]
	}
	return s
}

// TestFlushBeforeExit: the forced-exit wrapper flushes the log for at most
// forcedExitFlushBudget, then exits with the code it was given.
func TestFlushBeforeExit(t *testing.T) {
	var events []string
	flush := func(d time.Duration) { events = append(events, fmt.Sprintf("flush(%s)", d)) }
	exit := func(code int) { events = append(events, fmt.Sprintf("exit(%d)", code)) }
	flushBeforeExit(flush, exit)(130)
	want := []string{"flush(100ms)", "exit(130)"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %q, want %q", events, want)
	}
	if forcedExitFlushBudget != 100*time.Millisecond {
		t.Fatalf("forcedExitFlushBudget = %s, want 100ms", forcedExitFlushBudget)
	}
	if flushBeforeExit(flush, nil) == nil {
		t.Fatal("flushBeforeExit with a nil exit returned nil, want a function that calls os.Exit")
	}
}
