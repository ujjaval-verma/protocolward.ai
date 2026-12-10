// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"protocolward.ai/ward/internal/allowlist"
	"protocolward.ai/ward/internal/config"
	"protocolward.ai/ward/internal/dataplane"
	"protocolward.ai/ward/internal/decoy"
	"protocolward.ai/ward/internal/hostlist"
	"protocolward.ai/ward/internal/obs"
	"protocolward.ai/ward/internal/policy"
	"protocolward.ai/ward/internal/upstream"
	"protocolward.ai/ward/internal/web"
)

// dashListen pre-binds the dashboard TCP listener so startup-time bind
// failures surface synchronously (not via the goroutine that calls Serve).
func dashListen(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

// requireLoopbackDashAddr returns nil iff addr's host is a loopback literal
// (127.0.0.1, ::1, or "localhost"). The dashboard surfaces DNS-decision data
// (qnames in /healthz and the HTML decisions table); invariant 4 forbids
// flow data from leaving the device. The HTTP route exception is justified
// only by the loopback constraint; see internal/web package doc. The caller
// (serveDashAddr) has already run config.ValidateListen, so a split failure
// cannot occur here; if it did, host would be "" and fall through to the
// non-loopback refusal.
func requireLoopbackDashAddr(addr string) error {
	host, _, _ := net.SplitHostPort(addr)
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return nil
	}
	return fmt.Errorf("--dash-listen-addr %q is non-loopback; invariant 4 requires loopback bind (127.0.0.1, ::1, or localhost)", addr)
}

// dashboardListenAddr is the default dashboard bind, per ADR-0001 D12.
// Fixed today; a dashboard config option (config-file override) is planned.
// Loopback-only is load-bearing — see internal/web package doc.
const dashboardListenAddr = "127.0.0.1:18987"

// serveError carries an exit code and a structured remediation hint so callers
// can surface the right code without calling os.Exit inside library code.
// Invariant #8: every error names a remediation.
type serveError struct {
	Code        int
	Message     string
	Remediation string
}

// remediationMarker separates a cause from its remediation. It matches the
// marker that internal/ loader errors use (invariant 8); serveError.Error and
// loaderServeError are the two sites that must agree on it.
const remediationMarker = " — remediation: "

func (e *serveError) Error() string {
	if e.Remediation != "" {
		return e.Message + remediationMarker + e.Remediation
	}
	return e.Message
}

// loaderServeError builds the startup error for a failed list or decoy load.
// A loader error that already names a remediation keeps it as the primary
// hint; serve's path hint is appended as secondary, so the error carries one
// remediation marker. It prints the startup error before returning.
func loaderServeError(label, what string, err error, pathRem string) *serveError {
	msg := what + " load failed: " + err.Error()
	rem := pathRem
	// Split at the last marker: the loader hint is the tail of the error, and
	// a quoted path may itself contain the marker text.
	s := err.Error()
	if i := strings.LastIndex(s, remediationMarker); i >= 0 {
		msg = what + " load failed: " + s[:i]
		if loaderRem := strings.TrimSpace(s[i+len(remediationMarker):]); loaderRem != "" {
			rem = loaderRem + " (secondary: " + pathRem + ")"
		}
	}
	printStartupError(label, msg, rem)
	return &serveError{Code: 1, Message: msg, Remediation: rem}
}

// serveOpts holds the parsed flags for the serve subcommand.
type serveOpts struct {
	configPath string
	// dashListenAddr overrides the dashboard bind. Empty means use the
	// dashboardListenAddr default (127.0.0.1:18987). Tests set this to a
	// free ephemeral address ("127.0.0.1:0") so parallel test runs don't
	// collide on the hardcoded production port (Ralph B1).
	dashListenAddr string
	// listenAddr overrides listen: from ward.yaml for this run. Empty means
	// use ward.yaml. Unlike ward.yaml's listen:, port 0 is allowed: the
	// kernel picks the port and ward holds it (tests rely on this).
	listenAddr string
	// newDataplane overrides the dataplane constructor. Nil means
	// dataplane.NewServer. Only tests set it (to inject an init failure).
	newDataplane func(dataplane.Config) (*dataplane.Server, error)
	// listenDash overrides how the dashboard listener is bound. Nil means
	// dashListen (net.Listen). Only tests set it, to learn the address ward
	// bound and to see that ward closed it.
	listenDash func(addr string) (net.Listener, error)
	// newLogWriter overrides the async log writer constructor, so a test can
	// see the queue bound serveRun passes and hold the writer's output. Nil
	// means newServeLogWriter on os.Stdout.
	newLogWriter func(out io.Writer, bufBytes int) *obs.AsyncWriter
	// notifySignals overrides how the second-signal exit hatch subscribes to
	// SIGINT/SIGTERM. Nil means notifyShutdownSignals. Only tests set it.
	notifySignals signalNotifier
	// exit overrides the hatch's exit function. Nil means os.Exit. Only tests
	// set it.
	exit func(int)
}

// signalNotifier subscribes to the shutdown signals and returns the channel
// they arrive on and a function that unsubscribes.
type signalNotifier func() (<-chan os.Signal, func())

// notifyShutdownSignals is the production signalNotifier: SIGINT and SIGTERM
// on a 1-buffered channel.
func notifyShutdownSignals() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch, func() { signal.Stop(ch) }
}

// exitHatch is the second-signal escape hatch. Once armed, a SIGINT or
// SIGTERM closes the dashboard and exits 130 at once, skipping the drain and
// every deferred cleanup. It does not call Adapter.Close: Close waits behind
// an in-flight Classify and then up to CloseGrace for the child, which would
// defeat an immediate exit. When ward exits the kernel closes the child's
// stdin, the same EOF Close sends, and init reaps the orphan.
//
// arm and disarm must be ordered by happens-before (the same goroutine or a
// channel handoff); the hatch has no mutex.
type exitHatch struct {
	notify   signalNotifier
	exit     func(int)
	done     chan struct{} // closed by disarm; nil until armed
	finished chan struct{} // closed when the hatch goroutine has returned
	disarmed bool
}

// newExitHatch returns an unarmed hatch. A nil notify means
// notifyShutdownSignals; a nil exit means os.Exit.
func newExitHatch(notify signalNotifier, exit func(int)) *exitHatch {
	if notify == nil {
		notify = notifyShutdownSignals
	}
	if exit == nil {
		exit = os.Exit
	}
	return &exitHatch{notify: notify, exit: exit}
}

// arm subscribes to the shutdown signals and starts the goroutine that fires
// on the next one. The subscription ends when budget elapses or at disarm,
// whichever comes first. A hatch arms at most once: a second call is a no-op,
// so disarm always ends the one subscription there is.
func (h *exitHatch) arm(budget time.Duration, dash io.Closer) {
	if h.done != nil {
		return
	}
	sigCh, stop := h.notify()
	h.done, h.finished = make(chan struct{}), make(chan struct{})
	done, finished := h.done, h.finished
	fire := func() {
		_ = dash.Close()
		// Second signal during shutdown → immediate exit (130 = 128+SIGINT).
		h.exit(130)
	}
	go func() {
		// Registered first so it runs last: disarm cannot return while the
		// goroutine is still subscribed.
		defer close(finished)
		defer stop()
		select {
		case <-sigCh:
			fire()
		case <-time.After(budget):
			// Drain budget elapsed; outer logic handles the forced close.
		case <-done:
			// A signal that arrived before disarm still fires.
			select {
			case <-sigCh:
				fire()
			default:
			}
		}
	}()
}

// disarm ends the subscription and waits for the hatch goroutine to return,
// so once it returns nothing is subscribed and exit can no longer be called.
// It is a no-op on an unarmed hatch and safe to call more than once. A signal
// that arrives after disarm is handled only by the NotifyContext in
// newServeCmd, whose context is already cancelled, so the process exits
// through the normal path rather than with 130.
func (h *exitHatch) disarm() {
	if h.done == nil {
		return
	}
	if !h.disarmed {
		h.disarmed = true
		close(h.done)
	}
	<-h.finished
}

// lipgloss styles for startup-error stderr output.
// Palette: amber label, plain text for message and remediation. No emojis.
// Per DESIGN.md: calm, direct, technically honest.
var (
	styleLabel       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214")) // amber
	stylePlain       = lipgloss.NewStyle()
	styleRemediation = lipgloss.NewStyle().Foreground(lipgloss.Color("250")) // light grey
)

// printStartupError prints a lipgloss-styled startup error to stderr AND emits
// a structured slog line. Both channels are required.
func printStartupError(label, message, remediation string) {
	fmt.Fprintln(os.Stderr, styleLabel.Render(label))
	fmt.Fprintln(os.Stderr, stylePlain.Render(message))
	if remediation != "" {
		fmt.Fprintln(os.Stderr, styleRemediation.Render("remediation: "+remediation))
	}
	slog.Error("startup error",
		"label", label,
		"error", message,
		"remediation", remediation,
	)
}

// resolveConfigPath implements the §5 search order:
//
//  1. --config flag (non-empty path, returned as-is — missing file is a fatal
//     error surfaced by Load, not here).
//  2. $XDG_CONFIG_HOME/protocol-ward/ward.yaml
//  3. /etc/protocolward/ward.yaml
//
// Returns the first path where the file exists, or a *serveError (Code 2)
// naming all searched locations if none are found. If --config was given
// explicitly, it is returned immediately even if the file is absent (Load will
// produce the right typed error with the path named).
func resolveConfigPath(flag string) (string, *serveError) {
	if flag != "" {
		return flag, nil
	}

	var candidates []string

	xdgHome := os.Getenv("XDG_CONFIG_HOME")
	if xdgHome == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			xdgHome = home + "/.config"
		}
	}
	if xdgHome != "" {
		candidates = append(candidates, xdgHome+"/protocol-ward/ward.yaml")
	}
	candidates = append(candidates, "/etc/protocolward/ward.yaml")

	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}

	// Build a human-readable list of searched paths for the remediation.
	searched := ""
	for i, p := range candidates {
		if i > 0 {
			searched += ", "
		}
		searched += p
	}
	return "", &serveError{
		Code:        2,
		Message:     fmt.Sprintf("no config file found; searched: %s", searched),
		Remediation: fmt.Sprintf("create ward.yaml at one of the searched paths or pass --config PATH; see ward.example.yaml for a template"),
	}
}

// newServeClassifier builds the slow-path classifier from cfg.Model. It
// returns a nil classifier when no model is configured or a command model
// fails to start (startFailed is then true and ward runs fast-path-only).
// closeFn is never nil; it reaps the model child, if any. The switch itself is
// openModelClassifier, shared with ward eval.
func newServeClassifier(ctx context.Context, cfg config.Config) (c dataplane.SlowPathClassifier, closeFn func(), startFailed bool) {
	if cfg.Model == nil {
		// No model: stanza — fast-path-only.
		return nil, func() {}, false
	}
	c, closeFn, err := openModelClassifier(ctx, cfg.Model, slog.Default())
	if err != nil {
		// Continue with nil classifier — ward runs fast-path-only.
		// Single canonical `policy: model unavailable` slog line so
		// operators see one event, not two (Ralph N3). stderr still
		// gets the lipgloss-styled startup line for human eyes; the
		// slog stream gets the canonical msg.
		msg := fmt.Sprintf("policy: model unavailable: %v", err)
		rem := "fix model.command in ward.yaml, or remove the model: stanza to run fast-path-only"
		fmt.Fprintln(os.Stderr, styleLabel.Render("model error"))
		fmt.Fprintln(os.Stderr, stylePlain.Render(msg))
		fmt.Fprintln(os.Stderr, styleRemediation.Render("remediation: "+rem))
		slog.Warn("policy: model unavailable",
			"error", err.Error(),
			"remediation", rem,
		)
		return nil, closeFn, true
	}
	return c, closeFn, false
}

// dashboardOptions builds the /healthz sources from srv, whether the model
// failed to start, and the log writer's dropped-lines count. It does not
// set Flags. A nil srv is safe until a source is called.
func dashboardOptions(srv *dataplane.Server, modelStartFailed bool, logDropped func() uint64) web.Options {
	return web.Options{
		ClassifyDropped: srv.ClassifyDropped,
		DNSAddr:         srv.Addr,
		LogDropped:      logDropped,
		Classifier: func() string {
			// A model that failed to start leaves classification off until
			// ward restarts: report unavailable, not none. Checked first.
			if modelStartFailed {
				return dataplane.ClassifierStateUnavailable
			}
			return srv.ClassifierState()
		},
	}
}

// startDashboard builds the dashboard handler, binds addr with listen (nil
// means dashListen), serves in a goroutine and logs dashboard: ready with the
// bound address. On a bind failure it prints the startup error and returns a
// *serveError (Code 1).
func startDashboard(addr string, listen func(string) (net.Listener, error), store *web.Store, flags *web.FlagLog, srv *dataplane.Server, modelStartFailed bool, logDropped func() uint64) (*http.Server, error) {
	opts := dashboardOptions(srv, modelStartFailed, logDropped)
	opts.Flags = flags
	dashSrv := &http.Server{
		Addr:              addr,
		Handler:           web.HandlerWithOptions(store, opts),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if listen == nil {
		listen = dashListen
	}
	dashListener, err := listen(addr)
	if err != nil {
		msg := fmt.Sprintf("dashboard listen failed: %v", err)
		rem := "verify nothing else is using " + addr + ", or pass --dash-listen-addr with another loopback address"
		printStartupError("dashboard error", msg, rem)
		return nil, &serveError{Code: 1, Message: msg, Remediation: rem}
	}
	go func() {
		if err := dashSrv.Serve(dashListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("dashboard: serve error",
				"error", err.Error(),
				"remediation", "check the dashboard listener; this is unexpected",
			)
		}
	}()
	slog.Info("dashboard: ready", "listen", dashListener.Addr().String())
	return dashSrv, nil
}

// loadServeConfig resolves the config path, loads and validates the config and
// applies the --listen-addr override. It returns an untyped nil or a
// *serveError (Code 2), printing the startup error before it returns.
func loadServeConfig(opts serveOpts) (config.Config, error) {
	// ── Step 1: Resolve config path ──────────────────────────────────────────
	cfgPath, se := resolveConfigPath(opts.configPath)
	if se != nil {
		printStartupError("config error", se.Message, se.Remediation)
		return config.Config{}, se
	}

	// ── Step 2: Load + validate config ───────────────────────────────────────
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return config.Config{}, mapConfigLoadError(cfgPath, err)
	}
	// The flag uses config.ValidateListen with port 0 allowed.
	if opts.listenAddr != "" {
		if _, err := config.ValidateListen(opts.listenAddr, true); err != nil {
			msg := fmt.Sprintf("invalid --listen-addr %q: %v", opts.listenAddr, err)
			rem := "pass --listen-addr as host:port with a port from 0 to 65535, for example 127.0.0.1:5354 (port 0 lets the kernel pick)"
			printStartupError("config error", msg, rem)
			return config.Config{}, &serveError{Code: 2, Message: msg, Remediation: rem}
		}
		cfg.Listen = opts.listenAddr
	}
	return cfg, nil
}

// newUpstreamClients constructs one upstream client per configured upstream,
// in order, and logs the upstream count. The first failure prints the startup
// error and returns a *serveError (Code 1).
func newUpstreamClients(cfg config.Config) ([]dataplane.Resolver, error) {
	clients := make([]dataplane.Resolver, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		upCfg := upstream.Config{
			Address:     u.Address,
			ServerName:  u.ServerName,
			DialTimeout: cfg.Timeouts.Dial,
			TLSConfig:   buildUpstreamTLSConfig(u),
		}
		c, err := upstream.New(upCfg)
		if err != nil {
			msg := fmt.Sprintf("upstream %q construction failed: %v", u.Address, err)
			rem := fmt.Sprintf("check the address and server_name for upstream %q in ward.yaml", u.Address)
			printStartupError("upstream error", msg, rem)
			return nil, &serveError{Code: 1, Message: msg, Remediation: rem}
		}
		clients = append(clients, c)
	}

	// Name the upstream count so
	// single-unreachable-upstream behavior is auditable.
	slog.Info("ward serve: starting with N upstreams; queries will SERVFAIL if all are unreachable",
		"upstreams", len(clients),
	)
	return clients, nil
}

// loadHostLists compiles the configured blocklists and allowlists. An
// unconfigured list is returned as a nil policy.Matcher interface: block and
// allow are assigned only inside their len(...) > 0 branches, so a nil
// *hostlist.Set never ends up in a non-nil interface. A load failure prints
// the startup error and returns a *serveError (Code 1).
func loadHostLists(cfg config.Config) (allow, block policy.Matcher, err error) {
	if len(cfg.Blocklists) == 0 && len(cfg.Allowlists) == 0 {
		slog.Info("policy: not configured — running as pure DNS forwarder",
			"remediation", "add a blocklists: or allowlists: section to ward.yaml to enable policy",
		)
	} else {
		if len(cfg.Blocklists) > 0 {
			set, stats, err := hostlist.Load(cfg.Blocklists)
			if err != nil {
				return nil, nil, loaderServeError("blocklist error", "blocklist", err,
					"check blocklists[*].path values in ward.yaml; see ward.example.yaml for a template")
			}
			logListSourceStats(stats)
			slog.Info("blocklist: ready",
				"sources", len(stats),
				"total_entries", totalEntries(stats),
			)
			block = set
		}
		if len(cfg.Allowlists) > 0 {
			set, stats, err := allowlist.Load(cfg.Allowlists)
			if err != nil {
				return nil, nil, loaderServeError("allowlist error", "allowlist", err,
					"check allowlists[*].path values in ward.yaml; see ward.example.yaml for a template")
			}
			logListSourceStats(stats)
			slog.Info("allowlist: ready",
				"sources", len(stats),
				"total_entries", totalEntries(stats),
			)
			allow = set
		}
		// engineReadyBanner emission deferred until after decoy load so the
		// banner can include decoys_loaded in a single line.
	}
	return allow, block, nil
}

// loadDecoys compiles the configured decoy sources. With none configured it
// returns nil, 0, nil. A load failure prints the startup error and returns a
// *serveError (Code 1). total is the entry count across all sources.
func loadDecoys(cfg config.Config) (decoys *decoy.Set, total int, err error) {
	if len(cfg.Decoys) > 0 {
		set, stats, err := decoy.New(cfg.Decoys)
		if err != nil {
			return nil, 0, loaderServeError("decoy error", "decoy", err,
				"check decoys[*].path values in ward.yaml")
		}
		for _, st := range stats {
			slog.Info("decoy: loaded source",
				"id", st.ID,
				"path", st.Path,
				"entries", st.Entries,
				"skipped_lines", st.SkippedLines,
				"load_duration_ms", st.LoadDuration.Milliseconds(),
			)
			total += st.Entries
		}
		slog.Info("decoy: ready",
			"sources", len(stats),
			"total_entries", total,
		)
		decoys = set
	}
	return decoys, total, nil
}

// loadServePolicy loads the host lists, builds the policy engine, loads the
// decoys and then emits the engine-ready banner so it can carry decoys_loaded.
// A list error returns before any decoy loads. The engine is always non-nil on
// success: with nil allow and block it forwards everything.
func loadServePolicy(cfg config.Config) (*policy.Engine, *decoy.Set, error) {
	allowSet, blockSet, err := loadHostLists(cfg)
	if err != nil {
		return nil, nil, err
	}

	// The engine is always non-nil; with nil allow and block it forwards everything.
	engine := policy.NewEngine(allowSet, blockSet)

	// Compile decoys (if any).
	decoySet, totalDecoys, err := loadDecoys(cfg)
	if err != nil {
		return nil, nil, err
	}
	// Emit the engine ready banner now that decoys are loaded so the line
	// can carry decoys_loaded alongside the policy mode + block-response shape.
	if allowSet != nil || blockSet != nil {
		logEngineReadyBanner(allowSet, blockSet, cfg.BlockResponse, totalDecoys)
	}
	return engine, decoySet, nil
}

// serveDashAddr resolves the dashboard bind address (default when unset) and
// enforces the loopback-only rule of invariant 4. Callers must run it before
// binding anything. A rejected address prints the startup error and returns a
// *serveError: Code 2 for a malformed address (config.ValidateListen), Code 1
// for a non-loopback one.
func serveDashAddr(opts serveOpts) (string, error) {
	dashAddr := opts.dashListenAddr
	if dashAddr == "" {
		dashAddr = dashboardListenAddr
	}
	if _, err := config.ValidateListen(dashAddr, true); err != nil {
		msg := fmt.Sprintf("invalid --dash-listen-addr %q: %v", dashAddr, err)
		rem := "pass --dash-listen-addr as host:port on a loopback host (127.0.0.1, ::1, or localhost) with a port from 0 to 65535, for example 127.0.0.1:18987 (port 0 lets the kernel pick)"
		printStartupError("config error", msg, rem)
		return "", &serveError{Code: 2, Message: msg, Remediation: rem}
	}
	if err := requireLoopbackDashAddr(dashAddr); err != nil {
		msg := err.Error()
		rem := "bind 127.0.0.1, ::1, or localhost only; non-loopback dashboard bind requires a separate invariant 4 re-review (see internal/web package doc)"
		printStartupError("dashboard error", msg, rem)
		return "", &serveError{Code: 1, Message: msg, Remediation: rem}
	}
	return dashAddr, nil
}

// newServeDataplane constructs the dataplane server from dpCfg using
// opts.newDataplane (dataplane.NewServer when nil). A failure, including a
// constructor that returns no server, prints the startup error and returns a
// *serveError (Code 1) whose remediation comes from bindErrRemediationFor (or
// a report-a-bug note when the constructor returns no server).
func newServeDataplane(opts serveOpts, dpCfg dataplane.Config) (*dataplane.Server, error) {
	newDP := opts.newDataplane
	if newDP == nil {
		newDP = dataplane.NewServer
	}
	srv, err := newDP(dpCfg)
	nilServer := err == nil && srv == nil
	if nilServer {
		err = errors.New("newDataplane returned a nil server")
	}
	if err != nil {
		msg := fmt.Sprintf("dataplane init failed: %v", err)
		rem := "internal error: the dataplane constructor returned no server; report this as a bug"
		if !nilServer {
			rem = bindErrRemediationFor(err, dpCfg.ListenAddr, opts.listenAddr != "")
		}
		printStartupError("startup error", msg, rem)
		return nil, &serveError{Code: 1, Message: msg, Remediation: rem}
	}
	return srv, nil
}

// logFlushBudget bounds the final log flush when serveRun returns: how long
// ward waits for a stalled stdout reader before it exits anyway.
const logFlushBudget = 2 * time.Second

// forcedExitFlushBudget bounds the log flush before a second-signal forced
// exit, so the exit stays immediate even when stdout is stalled.
const forcedExitFlushBudget = 100 * time.Millisecond

// installServeLogger makes the default logger write JSON at level to an
// obs.AsyncWriter on stdout, so no log call waits on stdout, and returns the
// flush that stops it. The flush writes every line queued before it, in the
// order the handler serialised them, then switches to direct writes, so once
// the flush completes a line logged after it is written after everything
// queued and never lost; after a timed-out flush, later lines may be lost.
// It waits at most budget (ctx may already be cancelled by a signal) and
// reports a failure on stderr, never through slog: stdout is the stuck
// thing. serveRun defers it first, so it runs after the hatch is disarmed:
// a signal during a stalled final flush is ignored for up to logFlushBudget.
// bufBytes is the queue bound (config.Config.LogBuffer). The second return
// value is the writer's running count of dropped lines, for /healthz
// log_dropped.
func installServeLogger(ctx context.Context, level string, bufBytes int, newWriter func(io.Writer, int) *obs.AsyncWriter) (func(budget time.Duration), func() uint64) {
	if newWriter == nil {
		newWriter = newServeLogWriter
	}
	aw := newWriter(os.Stdout, bufBytes)
	slog.SetDefault(obs.NewLogger(level, aw))
	flush := func(budget time.Duration) {
		flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
		defer cancel()
		if err := aw.Close(flushCtx); err != nil {
			fmt.Fprintln(os.Stderr, "ward serve: "+err.Error())
		}
	}
	return flush, aw.Dropped
}

// newServeLogWriter returns the async log writer for out, with a queue of
// bufBytes (ward.yaml log_buffer) and a WARN/ERROR reserve of a quarter of
// it. A bufBytes <= 0 means config.DefaultLogBufferBytes.
func newServeLogWriter(out io.Writer, bufBytes int) *obs.AsyncWriter {
	if bufBytes <= 0 {
		bufBytes = config.DefaultLogBufferBytes
	}
	return obs.NewAsyncWriter(out, bufBytes, bufBytes/4)
}

// flushBeforeExit wraps the hatch's exit function: it flushes the log for at
// most forcedExitFlushBudget, then exits with code. A nil exit means os.Exit.
func flushBeforeExit(flush func(time.Duration), exit func(int)) func(int) {
	if exit == nil {
		exit = os.Exit
	}
	return func(code int) {
		flush(forcedExitFlushBudget)
		exit(code)
	}
}

// dataplaneBlockResponse maps the loaded block-response config onto the
// dataplane's own type, one explicit case per mode. config.Load never lets
// an unset mode through (a missing or empty mode defaults to address, an
// unknown one is rejected), so an unset mode only arrives from a hand-built
// config. It maps to the zero Mode, which dataplane.NewServer rejects with
// its remediation.
func dataplaneBlockResponse(br config.BlockResponseConfig) dataplane.BlockResponse {
	out := dataplane.BlockResponse{A: br.A, AAAA: br.AAAA}
	switch br.Mode {
	case config.BlockResponseModeAddress:
		out.Mode = dataplane.BlockResponseAddress
	case config.BlockResponseModeNXDOMAIN:
		out.Mode = dataplane.BlockResponseNXDOMAIN
	default:
		// Unset: leave Mode zero so NewServer reports it.
	}
	return out
}

// serveDataplaneConfig assembles the dataplane.Config serveRun hands to the
// dataplane constructor from the loaded config and the pieces built so far.
func serveDataplaneConfig(cfg config.Config, clients []dataplane.Resolver, engine *policy.Engine, decoys *decoy.Set, dash *web.Store, flags *web.FlagLog, classifier dataplane.SlowPathClassifier) dataplane.Config {
	return dataplane.Config{
		ListenAddr:      cfg.Listen,
		Resolvers:       clients,
		Engine:          engine,
		Decoys:          decoys,
		Decisions:       dash,
		Flags:           flags,
		BlockResponse:   dataplaneBlockResponse(cfg.BlockResponse),
		CounterSeed:     0,
		QueryTimeout:    cfg.Timeouts.Query,
		ShutdownTimeout: cfg.Timeouts.Shutdown,
		Classifier:      classifier,
	}
}

// serveRun is the testable core of the serve subcommand. It returns a
// *serveError on error (Code 1 or 2). A nil return means clean exit.
func serveRun(ctx context.Context, opts serveOpts) error {
	// ── Steps 1-2: Resolve, load and validate config ─────────────────────────
	cfg, err := loadServeConfig(opts)
	if err != nil {
		return err
	}

	// ── Step 3: Bootstrap structured logging ─────────────────────────────────
	flushLog, logDropped := installServeLogger(ctx, cfg.LogLevel, cfg.LogBuffer, opts.newLogWriter)
	defer flushLog(logFlushBudget) // registered first, so it runs last

	// ── Step 3b: Dashboard flag (format and loopback) ────────────────────────
	// Loopback-only bind is load-bearing per invariant 4 corollary
	// (internal/web package doc); the check runs before any bind, and before
	// upstream and list loading so a bad flag is reported first.
	dashAddr, err := serveDashAddr(opts)
	if err != nil {
		return err
	}

	// ── Step 4: Construct upstream clients ───────────────────────────────────
	clients, err := newUpstreamClients(cfg)
	if err != nil {
		return err
	}

	// ── Steps 4b-4c: Compile lists and decoys, build the policy engine ───────
	engine, decoySet, err := loadServePolicy(cfg)
	if err != nil {
		return err
	}

	// ── Step 4d: Dashboard store and flag log ───────────────────────────────
	// The store is constructed before the dataplane so we can pass it as the
	// DecisionRecorder.
	dashStore := web.NewStore()
	// flagLog is the dataplane's FlagRecorder and the dashboard's Flags
	// panel source (flag-only — never enforced).
	flagLog := web.NewFlagLog()

	// ── Step 4e: Construct slow-path adapter (if cfg.Model present) ──────────
	classifier, closeClassifier, modelStartFailed := newServeClassifier(ctx, cfg)
	hatch := newExitHatch(opts.notifySignals, flushBeforeExit(flushLog, opts.exit))
	defer hatch.disarm()
	// Deferred so every return path reaps the child after any srv.Shutdown has drained classifyAsync (Risk #2).
	// The hatch is disarmed after the reap: while its budget (timeouts.shutdown + 2s from the first
	// signal) lasts, a second signal during the reap still exits 130 (the exit skips the defers).
	defer closeClassifier()

	// ── Step 5: Construct dataplane server ───────────────────────────────────
	srv, err := newServeDataplane(opts, serveDataplaneConfig(cfg, clients, engine, decoySet, dashStore, flagLog, classifier))
	if err != nil {
		// Adapter cleanup runs via the deferred close above.
		return err
	}

	// ── Step 5b: Start the dashboard ─────────────────────────────────────────
	// Only now, so /healthz can read the server and the model state from its first
	// answer. /healthz reads the DNS address from the server on each request; it
	// stays "" until Serve announces readiness. NewServer binds nothing, so a
	// listen failure here needs no dataplane cleanup.
	dashSrv, err := startDashboard(dashAddr, opts.listenDash, dashStore, flagLog, srv, modelStartFailed, logDropped)
	if err != nil {
		return err
	}
	defer func() { _ = dashSrv.Close() }()

	// ── Steps 6-8: Serve, wait for a signal or a listener exit, shut down ─────
	return serveUntilStopped(ctx, srv, dashSrv, hatch, cfg, opts.listenAddr != "")
}

// serveUntilStopped serves until the listener exits or ctx is cancelled. On a
// listener exit it closes the dashboard and returns an untyped nil or a
// *serveError (Code 1). On cancel it arms the second-signal hatch, logs the
// drain, runs shutdownServe and returns nil. fromFlag says the listen address
// came from --listen-addr. Once the dataplane announces readiness
// (`Listening()` closes, which never happens if a Shutdown began first), it
// logs the port-0 Warn when the address came from --listen-addr with port 0.
func serveUntilStopped(ctx context.Context, srv *dataplane.Server, dash dashServer, hatch *exitHatch, cfg config.Config, fromFlag bool) error {
	// ── Step 6: Start serving (unblocks when shutdown completes) ─────────────
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx)
	}()

	// ── Step 7: Wait for signal or context cancel ─────────────────────────────
	// The first signal arrives through ctx: in production ctx comes from
	// signal.NotifyContext (in newServeCmd), which handles SIGINT/SIGTERM, and
	// tests inject cancellation directly. The second-signal hatch subscribes
	// separately and only once ctx is done, so no first signal can bypass it.

	// listening is set to nil once it fires: a nil channel never fires again.
	listening := srv.Listening()
wait:
	for {
		select {
		case <-listening:
			listening = nil
			if fromFlag {
				warnKernelPickedPort(cfg.Listen, srv.Addr())
			}
		case <-ctx.Done():
			// Context cancelled — arm the second-signal escape hatch NOW so that a
			// second SIGINT/SIGTERM during the drain budget forces an immediate exit.
			hatch.arm(cfg.Timeouts.Shutdown+2*time.Second, dash)
			break wait
		case err := <-serveErr:
			// The dataplane has already stopped both DNS listeners and drained
			// in-flight queries. Close the dashboard too, so an early exit
			// (e.g. the DNS port is taken) leaves no listener behind.
			_ = dash.Close()
			if err != nil {
				msg := fmt.Sprintf("listener error: %v", err)
				rem := bindErrRemediationFor(err, cfg.Listen, fromFlag)
				printStartupError("startup error", msg, rem)
				return &serveError{Code: 1, Message: msg, Remediation: rem}
			}
			return nil
		}
	}

	slog.Info("ward serve: shutdown signal received; draining in-flight queries",
		"shutdown_budget", cfg.Timeouts.Shutdown.String(),
	)

	shutdownServe(ctx, srv, dash, serveErr, cfg.Timeouts.Shutdown, cfg.Listen, fromFlag)
	return nil
}

// dashServer is the part of *http.Server the shutdown steps use.
type dashServer interface {
	Close() error
	Shutdown(context.Context) error
}

// shutdownServe is the graceful shutdown: the dashboard first (1 s), then
// the dataplane drain within budget, then a bounded wait for Serve to return.
// A non-nil error from Serve (a listener error or failed bind that raced the
// shutdown signal) is logged at Error with the same remediation the early-exit
// path prints, if Serve returns it within the 500 ms wait.
func shutdownServe(ctx context.Context, srv *dataplane.Server, dash dashServer, serveErr <-chan error, budget time.Duration, listenAddr string, fromFlag bool) {
	// ctx is already cancelled here (the first signal). The shutdown steps keep
	// its values but not its cancellation: budget and the 1 s dashboard window bound them.
	base := context.WithoutCancel(ctx)

	// ── Step 8: Graceful shutdown ─────────────────────────────────────────────
	shutdownCtx, shutdownCancel := context.WithTimeout(base, budget)
	defer shutdownCancel()

	// Shut the dashboard down first — it's bounded by ReadHeaderTimeout and
	// has no long-running handlers; do this before the DNS drain so a stuck
	// healthz probe can't block the listener close.
	dashShutdownCtx, dashCancel := context.WithTimeout(base, 1*time.Second)
	defer dashCancel()
	if err := dash.Shutdown(dashShutdownCtx); err != nil {
		slog.Warn("dashboard: shutdown error", "error", err.Error())
	}

	if err := srv.Shutdown(shutdownCtx); err != nil {
		switch {
		case errors.Is(err, dataplane.ErrDrainTimeout) || shutdownCtx.Err() != nil:
			slog.Warn("ward serve: shutdown drain budget elapsed; forcing close",
				"error", err.Error(),
				"remediation", "in-flight queries or classifications were still running when timeouts.shutdown ran out; if the error counts the classifications (the drain itself timed out), 0 means a query, not the classifier, was stuck; raise timeouts.shutdown in ward.yaml if this recurs",
			)
		case errors.Is(err, dataplane.ErrNotStarted):
			// dataplane.ErrNotStarted, and the drain finished: a listener was not serving
			// when this Shutdown ran. Three cases reach here: neither listener had started
			// (Shutdown before Serve activated them); another Shutdown (for example Serve's
			// own abort after a listener error) already stopped them, and this call waited
			// for it and drained; or one was serving and was stopped and drained while the
			// other had not started. The error names the transport(s). Harmless: Serve still
			// returns. Log at DEBUG so it doesn't alarm operators. If a listener error
			// made Serve stop (its own abort, or a failed bind), Serve returns that error
			// and the drain below logs it at Error if Serve returns within its 500 ms
			// wait, whichever Shutdown stopped the listeners; this line only says nothing
			// is left serving.
			slog.Debug("ward serve: a DNS listener was not serving when shutdown ran (not started yet, or already stopped by another shutdown); every listener that was serving is stopped and drained",
				"error", err.Error(),
				"remediation", "none needed: nothing is left serving",
			)
		default:
			slog.Error("ward serve: shutdown error",
				"error", err.Error(),
				"remediation", "check the listener error logged next, if any, and the log above",
			)
		}
	}

	// Drain the serveErr channel so the goroutine exits cleanly.
	select {
	case err := <-serveErr:
		if err != nil {
			slog.Error("ward serve: listener error during shutdown",
				"error", err.Error(),
				"remediation", bindErrRemediationFor(err, listenAddr, fromFlag),
			)
		}
	case <-time.After(500 * time.Millisecond):
	}

	slog.Info("ward serve: stopped")
}

// buildUpstreamTLSConfig returns a *tls.Config that pins the upstream to the
// caller-supplied CA bundle (parsed by config.Load and exposed via
// u.RootCAs), or nil to fall back to system roots when no ca_bundle: is set.
// Extracted from serveRun so the wiring is unit-testable (Ralph F2).
func buildUpstreamTLSConfig(u config.Upstream) *tls.Config {
	if u.RootCAs == nil {
		return nil
	}
	return &tls.Config{
		ServerName: u.ServerName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    u.RootCAs,
	}
}

// warnKernelPickedPort logs a Warn when listenAddr, a --listen-addr value
// that loadServeConfig has already validated, asks for port 0. boundAddr is
// the address the dataplane bound (Server.Addr once Listening is closed).
func warnKernelPickedPort(listenAddr, boundAddr string) {
	port, err := config.ValidateListen(listenAddr, true)
	if err != nil || port != 0 {
		return
	}
	slog.Warn("ward serve: --listen-addr port 0; the kernel picks the DNS port",
		"listen_addr", listenAddr,
		"addr", boundAddr,
		"remediation", "point clients at the addr field of this line, which changes on every start; for production pass --listen-addr with a fixed port, or drop the flag to use listen in ward.yaml")
}

// bindErrRemediation returns a remediation hint appropriate for the given
// error and listen address (as set in ward.yaml). Specialises on ":53"
// permission-denied to name the setcap recipe.
func bindErrRemediation(err error, listenAddr string) string {
	return bindErrRemediationFor(err, listenAddr, false)
}

// bindErrRemediationFor is bindErrRemediation with the source of the address
// made explicit: when fromFlag is true the address came from --listen-addr, so
// the hint names that flag instead of ward.yaml.
//
// Serve wraps ErrListenerStopped only when ward was not stopping when it saw
// the error, so the ErrListenerStopped text fits both the early-exit and the shutdown path.
func bindErrRemediationFor(err error, listenAddr string, fromFlag bool) string {
	if errors.Is(err, dataplane.ErrListenerStopped) {
		if fromFlag {
			return fmt.Sprintf("a DNS listener failed while serving, not because ward was asked to stop; to serve DNS again, restart ward, and if the failure recurs, check that this host's network interface for --listen-addr (%s) is up and, if that sets a specific IP address, that the address is still assigned to this host", listenAddr)
		}
		return fmt.Sprintf("a DNS listener failed while serving, not because ward was asked to stop; to serve DNS again, restart ward, and if the failure recurs, check that this host's network interface for listen in ward.yaml (%s) is up and, if that sets a specific IP address, that the address is still assigned to this host", listenAddr)
	}
	errStr := err.Error()
	if containsAny(errStr, "permission denied", "operation not permitted") {
		_, port, _ := splitHostPort(listenAddr)
		if port == "53" || port == "853" {
			if fromFlag {
				return fmt.Sprintf("bind to %s requires CAP_NET_BIND_SERVICE; run `sudo setcap cap_net_bind_service=+ep ./bin/ward` or pass --listen-addr with a port >= 1024", listenAddr)
			}
			return fmt.Sprintf("bind to %s requires CAP_NET_BIND_SERVICE; run `sudo setcap cap_net_bind_service=+ep ./bin/ward` or set listen to a port >= 1024 in ward.yaml", listenAddr)
		}
		if n, perr := strconv.Atoi(port); perr == nil && n >= 1024 {
			// The port is already unprivileged, so "use a port >= 1024" is
			// advice the operator has followed; name what else can block it.
			if fromFlag {
				return fmt.Sprintf("bind to %s was refused; check sandbox or firewall rules, or pass --listen-addr with a different address", listenAddr)
			}
			return fmt.Sprintf("bind to %s was refused; check sandbox or firewall rules, or change listen in ward.yaml", listenAddr)
		}
		if fromFlag {
			return fmt.Sprintf("bind to %s was refused; ensure ward has permission or pass --listen-addr with a port >= 1024", listenAddr)
		}
		return fmt.Sprintf("bind to %s was refused; ensure ward has permission or use a port >= 1024", listenAddr)
	}
	if containsAny(errStr, "address already in use", "bind: address already in use") {
		if fromFlag {
			return fmt.Sprintf("port already in use at %s; stop the process using that port or change --listen-addr", listenAddr)
		}
		return fmt.Sprintf("port already in use at %s; stop the process using that port or change listen in ward.yaml", listenAddr)
	}
	if fromFlag {
		return "check the --listen-addr address and port availability"
	}
	return "check listen address and port availability in ward.yaml"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(s) >= len(sub) {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

func splitHostPort(addr string) (host, port string, err error) {
	// Simple wrapper; errors are non-fatal here (remediation fallback handles it).
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i], addr[i+1:], nil
		}
	}
	return addr, "", fmt.Errorf("no colon in address")
}

// logListSourceStats emits one INFO line per source. The "hostlist:" prefix
// is neutral; the kind-specific summary line ("blocklist: ready" or
// "allowlist: ready") is emitted by the caller.
func logListSourceStats(stats []hostlist.Stats) {
	for _, st := range stats {
		slog.Info("hostlist: loaded source",
			"id", st.ID,
			"path", st.Path,
			"entries", st.Entries,
			"skipped_lines", st.SkippedLines,
			"load_duration_ms", st.LoadDuration.Milliseconds(),
		)
	}
}

func totalEntries(stats []hostlist.Stats) int {
	n := 0
	for _, st := range stats {
		n += st.Entries
	}
	return n
}

// logEngineReadyBanner emits the "policy: engine ready" line.
// mode and block-response fields communicate the engine shape in one line.
// decoysLoaded, when non-zero, surfaces the decoy entry count in the same
// banner so operators see all hostname-classification surfaces at a glance
// (decoy-tripwire T8 Ralph I1).
func logEngineReadyBanner(allow, block policy.Matcher, br config.BlockResponseConfig, decoysLoaded int) {
	var mode string
	switch {
	case allow != nil && block != nil:
		mode = "allowlist+blocklist"
	case allow != nil:
		mode = "allowlist-only"
	case block != nil:
		mode = "blocklist-only"
	default:
		return // pure-forwarder banner already emitted by caller
	}
	attrs := []any{"mode", mode, "block_response_mode", string(br.Mode)}
	if br.Mode == config.BlockResponseModeAddress {
		attrs = append(attrs,
			"block_response_a", br.A.String(),
			"block_response_aaaa", br.AAAA.String(),
		)
	}
	if decoysLoaded > 0 {
		attrs = append(attrs, "decoys_loaded", decoysLoaded)
	}
	slog.Info("policy: engine ready", attrs...)
}

// newServeCmd builds the cobra command for `ward serve`.
func newServeCmd() *cobra.Command {
	var opts serveOpts

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the ward DNS forwarder daemon",
		Long: `ward serve starts the DNS-over-TLS forwarding daemon.

It listens for DNS queries on the configured address and forwards them to
the configured upstream resolvers over DNS-over-TLS (DoT).

Config file is located per the following search order:
  1. --config flag
  2. $XDG_CONFIG_HOME/protocol-ward/ward.yaml
  3. /etc/protocolward/ward.yaml`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			if err := serveRun(ctx, opts); err != nil {
				var se *serveError
				if errors.As(err, &se) {
					os.Exit(se.Code)
				}
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to ward.yaml config file")
	cmd.Flags().StringVar(&opts.dashListenAddr, "dash-listen-addr", "", "override the dashboard bind (default 127.0.0.1:18987; a dashboard config option is planned). Must bind loopback (127.0.0.1, ::1, or localhost); non-loopback requires invariant 4 re-review (see internal/web package doc)")
	cmd.Flags().StringVar(&opts.listenAddr, "listen-addr", "", "override listen: from ward.yaml for ward serve only (ward.yaml must still contain a valid listen:; ward doctor still probes listen:). Port 0 lets the kernel pick; the bound address is the addr field of the WARN line \"ward serve: --listen-addr port 0; the kernel picks the DNS port\" (not logged at log_level: error) and the dns_addr field of GET /healthz on the dashboard (reported at every log_level)")
	return cmd
}
