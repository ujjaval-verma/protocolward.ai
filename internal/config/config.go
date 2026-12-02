// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates the ward configuration from YAML.
package config

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"protocolward.ai/ward/internal/configexport"
	"protocolward.ai/ward/internal/hostlist"
)

// Upstream is a single DoT upstream resolver.
//
// CABundle, when non-empty, is the path to a PEM file containing one or more
// CA certificates that pin the upstream's TLS trust. The file is read and
// parsed by Load (after validation passes); the resulting *x509.CertPool is
// exposed via RootCAs so serve-time TLS construction does not need to
// re-touch the filesystem (eliminating an invariant-8 error branch). When
// CABundle is empty, RootCAs is nil and system roots are used by the upstream
// client (the existing behavior — see internal/upstream/upstream.go package
// doc).
type Upstream struct {
	Address    string         `yaml:"address"`
	ServerName string         `yaml:"server_name"`
	CABundle   string         `yaml:"ca_bundle"`
	RootCAs    *x509.CertPool `yaml:"-"`
}

// Timeouts holds per-operation timeout durations.
type Timeouts struct {
	Dial     time.Duration `yaml:"-"`
	Query    time.Duration `yaml:"-"`
	Shutdown time.Duration `yaml:"-"`
}

// rawTimeouts mirrors Timeouts with string fields for YAML decode.
type rawTimeouts struct {
	Dial     string `yaml:"dial"`
	Query    string `yaml:"query"`
	Shutdown string `yaml:"shutdown"`
}

// BlockResponseMode controls the shape of the DNS response returned on a
// blocklist hit. "address" returns the configured A/AAAA (with NXDOMAIN
// for other qtypes); "nxdomain" returns NXDOMAIN for every qtype.
type BlockResponseMode string

const (
	BlockResponseModeAddress  BlockResponseMode = "address"
	BlockResponseModeNXDOMAIN BlockResponseMode = "nxdomain"
)

// BlockResponseConfig is the shape of a block response. A and AAAA are
// required iff Mode == BlockResponseModeAddress; in nxdomain mode they
// must be zero (strict footgun guard).
type BlockResponseConfig struct {
	Mode BlockResponseMode
	A    netip.Addr
	AAAA netip.Addr
}

// ModelBuiltinLexical selects the in-process lexical DGA detector
// (pkg/detect). It is the only built-in detector. Its verdicts are
// flag-only — surfaced on the dashboard and in logs, never enforced.
const ModelBuiltinLexical = "lexical"

// ModelConfig is the optional slow-path stanza. Absence (Config.Model ==
// nil) means "no slow path" — ward runs fast-path-only. When present,
// exactly one of Builtin or Command must be set: Builtin names an
// in-process detector (only ModelBuiltinLexical today); Command is the argv
// for a sibling adapter process. Env applies to Command only; when nil,
// internal/model.New inherits the parent's environment per os/exec default;
// pass an explicit empty slice to spawn the child with no environment.
type ModelConfig struct {
	Command []string `yaml:"command"`
	Env     []string `yaml:"env"`
	Builtin string   `yaml:"builtin"`
}

// DefaultLogBufferBytes is the async stdout log queue bound used when
// ward.yaml omits log_buffer (1MiB).
const DefaultLogBufferBytes = 1 << 20

// MinLogBufferBytes is the smallest log_buffer ward.yaml accepts (256KiB).
const MinLogBufferBytes = 256 << 10

// MaxLogBufferBytes is the largest log_buffer ward.yaml accepts (16MiB).
const MaxLogBufferBytes = 16 << 20

// Config is the fully-validated ward configuration.
type Config struct {
	Listen   string
	LogLevel string
	// LogBuffer is the async stdout log queue bound in bytes (ward.yaml
	// `log_buffer`); always within [MinLogBufferBytes, MaxLogBufferBytes]
	// after Load.
	LogBuffer     int
	Upstreams     []Upstream
	Blocklists    []hostlist.Source
	Allowlists    []hostlist.Source
	Decoys        []hostlist.Source
	BlockResponse BlockResponseConfig
	Timeouts      Timeouts
	Model         *ModelConfig
}

// rawConfig mirrors Config with string timeout fields for YAML decode.
type rawConfig struct {
	Listen        string             `yaml:"listen"`
	LogLevel      string             `yaml:"log_level"`
	LogBuffer     string             `yaml:"log_buffer"`
	Upstreams     []Upstream         `yaml:"upstreams"`
	Blocklists    *[]hostlist.Source `yaml:"blocklists"`
	Allowlists    *[]hostlist.Source `yaml:"allowlists"`
	Decoys        *[]hostlist.Source `yaml:"decoys"`
	BlockResponse *rawBlockResponse  `yaml:"block_response"`
	Timeouts      rawTimeouts        `yaml:"timeouts"`
	Model         *ModelConfig       `yaml:"model"`
}

type rawBlockResponse struct {
	Mode string `yaml:"mode"`
	A    string `yaml:"a"`
	AAAA string `yaml:"aaaa"`
}

// MissingFileError is returned when the config file cannot be found.
type MissingFileError struct {
	Path string
}

func (e *MissingFileError) Error() string {
	return fmt.Sprintf("config file not found: %s — create the file or pass --config with the path", e.Path)
}

// ParseError is returned when the YAML cannot be decoded.
type ParseError struct {
	Path string
	Err  error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("config parse error in %s: %v", e.Path, e.Err)
}

func (e *ParseError) Unwrap() error { return e.Err }

// ValidationError is returned when a parsed value fails semantic validation.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("config validation error: field %q: %s", e.Field, e.Message)
}

// Export serialises c to YAML for `ward config export`. Decoys are
// deliberately omitted — see invariant 6. The omission is structural:
// configexport.Document has no decoy field. The model stanza is not
// exported either (pre-existing behaviour, pinned by TestExport_Golden).
// The output is round-trip-loadable for the remaining fields: piping it
// through Load reproduces a Config whose values equal the input minus
// decoys and minus Model. Comment/key-order preservation is NOT a
// guarantee (not required by invariant 6).
//
// Note: upstream ca_bundle filesystem paths are included verbatim in the
// output. Redacting them is deferred to the Pro tier hardening pass
// (post-v0.1) — see invariant 6's scope (hostnames only) in
// docs/engineering/invariants.md.
//
// log_buffer is exported, in canonical KiB/MiB form, only when it differs
// from the default.
func Export(c Config) ([]byte, error) {
	doc := configexport.Document{
		Listen:     c.Listen,
		LogLevel:   c.LogLevel,
		Upstreams:  exportUpstreams(c.Upstreams),
		Blocklists: c.Blocklists,
		Allowlists: c.Allowlists,
		Timeouts: configexport.Timeouts{
			Dial:     c.Timeouts.Dial.String(),
			Query:    c.Timeouts.Query.String(),
			Shutdown: c.Timeouts.Shutdown.String(),
		},
	}
	// Write log_buffer only for a value Load accepts and round-trips: whole
	// KiB, in range, and not the default. Anything else is omitted.
	if c.LogBuffer != DefaultLogBufferBytes && c.LogBuffer >= MinLogBufferBytes &&
		c.LogBuffer <= MaxLogBufferBytes && c.LogBuffer%1024 == 0 {
		doc.LogBuffer = FormatLogBuffer(c.LogBuffer)
	}
	// block_response is omitted entirely when it equals the address-mode
	// defaults — keeps export output minimal and round-trip-correct
	// (parseBlockResponse(nil) reproduces the same default).
	br := c.BlockResponse
	defaultA := netip.MustParseAddr("0.0.0.0")
	defaultAAAA := netip.MustParseAddr("::")
	isDefaultAddr := br.Mode == BlockResponseModeAddress && br.A == defaultA && br.AAAA == defaultAAAA
	if !isDefaultAddr {
		rb := &configexport.BlockResponse{Mode: string(br.Mode)}
		if br.Mode == BlockResponseModeAddress {
			rb.A = br.A.String()
			rb.AAAA = br.AAAA.String()
		}
		doc.BlockResponse = rb
	}
	return configexport.Marshal(doc)
}

// FormatLogBuffer renders a byte count the way ward.yaml spells log_buffer:
// "<n>MiB" when it is a whole number of MiB, else "<n>KiB". It expects a
// positive whole number of KiB (Load only produces those); other values are
// truncated, e.g. 1500 gives "1KiB".
func FormatLogBuffer(n int) string {
	if n%(1<<20) == 0 {
		return strconv.Itoa(n>>20) + "MiB"
	}
	return strconv.Itoa(n>>10) + "KiB"
}

// exportUpstreams drops the runtime-only RootCAs pool. A nil input stays
// nil; yaml.v3 renders nil and empty slices identically as `[]`.
func exportUpstreams(in []Upstream) []configexport.Upstream {
	if in == nil {
		return nil
	}
	out := make([]configexport.Upstream, 0, len(in))
	for _, u := range in {
		out = append(out, configexport.Upstream{Address: u.Address, ServerName: u.ServerName, CABundle: u.CABundle})
	}
	return out
}

// ErrMultipleDocuments is wrapped by the *ParseError Load returns when the
// file holds a second non-empty YAML document.
var ErrMultipleDocuments = errors.New("multiple YAML documents")

// MultipleDocumentsError carries the line where the extra document starts.
// It matches ErrMultipleDocuments under errors.Is.
type MultipleDocumentsError struct{ Line int }

func (e *MultipleDocumentsError) Error() string {
	return fmt.Sprintf("%s: another document starts at line %d", ErrMultipleDocuments, e.Line)
}

// Is reports whether target is ErrMultipleDocuments.
func (e *MultipleDocumentsError) Is(target error) bool { return target == ErrMultipleDocuments }

// rejectExtraDocuments drains dec after the first document. Later documents
// whose only content is a null scalar (a trailing "---") are ignored; any
// other content, or a syntax error, is a *ParseError.
func rejectExtraDocuments(path string, dec *yaml.Decoder) error {
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return &ParseError{Path: path, Err: err}
		}
		if len(n.Content) == 1 && n.Content[0].Kind == yaml.ScalarNode && n.Content[0].Tag == "!!null" {
			continue
		}
		return &ParseError{Path: path, Err: &MultipleDocumentsError{Line: n.Line}}
	}
}

// Load reads the YAML file at path, applies defaults, validates, loads each
// upstream's ca_bundle PEM (after validation), and returns a Config. Errors
// are one of: *MissingFileError, *ParseError, *UnknownKeyError,
// *ValidationError.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, &MissingFileError{Path: path}
		}
		return Config{}, &ParseError{Path: path, Err: err}
	}

	raw, err := decodeRaw(path, data)
	if err != nil {
		return Config{}, err
	}

	// Apply behavioral defaults. listen has no default — network bind address
	// is a deployment decision and must be explicit (see ward.example.yaml).
	if raw.LogLevel == "" {
		raw.LogLevel = "info"
	}

	br, err := parseBlockResponse(raw.BlockResponse)
	if err != nil {
		return Config{}, err
	}

	logBuffer, err := parseLogBuffer(raw.LogBuffer)
	if err != nil {
		return Config{}, err
	}

	timeouts, err := parseTimeouts(raw.Timeouts)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Listen:        raw.Listen,
		LogLevel:      raw.LogLevel,
		LogBuffer:     logBuffer,
		Upstreams:     raw.Upstreams,
		Blocklists:    sourcesOrNil(raw.Blocklists),
		Allowlists:    sourcesOrNil(raw.Allowlists),
		Decoys:        sourcesOrNil(raw.Decoys),
		BlockResponse: br,
		Timeouts:      timeouts,
		Model:         raw.Model,
	}

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	// File I/O happens only after every pure check has passed, so other
	// validation errors take precedence over a ca_bundle error.
	if err := loadCABundles(cfg.Upstreams); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeRaw decodes the YAML in data strictly (KnownFields, so an unknown key
// fails the decode itself), then rejects null keys, then extra documents.
func decodeRaw(path string, data []byte) (rawConfig, error) {
	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return rawConfig{}, classifyDecodeError(path, err)
	}
	if keys := nullKeys(data); len(keys) > 0 {
		return rawConfig{}, &UnknownKeyError{Path: path, Keys: keys}
	}
	if err := rejectExtraDocuments(path, dec); err != nil {
		return rawConfig{}, err
	}
	return raw, nil
}

// parseTimeouts applies the timeout defaults, then parses dial, query and
// shutdown in that order.
func parseTimeouts(raw rawTimeouts) (Timeouts, error) {
	if raw.Dial == "" {
		raw.Dial = "3s"
	}
	if raw.Query == "" {
		raw.Query = "2s"
	}
	if raw.Shutdown == "" {
		raw.Shutdown = "5s"
	}

	dialDur, err := time.ParseDuration(raw.Dial)
	if err != nil {
		return Timeouts{}, &ValidationError{
			Field:   "timeouts.dial",
			Message: fmt.Sprintf("invalid duration %q: %v — remediation: use Go duration syntax, e.g. \"3s\"", raw.Dial, err),
		}
	}
	queryDur, err := time.ParseDuration(raw.Query)
	if err != nil {
		return Timeouts{}, &ValidationError{
			Field:   "timeouts.query",
			Message: fmt.Sprintf("invalid duration %q: %v — remediation: use Go duration syntax, e.g. \"2s\"", raw.Query, err),
		}
	}
	shutdownDur, err := time.ParseDuration(raw.Shutdown)
	if err != nil {
		return Timeouts{}, &ValidationError{
			Field:   "timeouts.shutdown",
			Message: fmt.Sprintf("invalid duration %q: %v — remediation: use Go duration syntax, e.g. \"5s\"", raw.Shutdown, err),
		}
	}

	return Timeouts{Dial: dialDur, Query: queryDur, Shutdown: shutdownDur}, nil
}

// sourcesOrNil returns nil for an omitted list, else the list itself.
func sourcesOrNil(p *[]hostlist.Source) []hostlist.Source {
	if p == nil {
		return nil
	}
	return *p
}

// loadCABundles reads each upstream's ca_bundle PEM file and sets RootCAs.
// Upstreams without a ca_bundle are left untouched (RootCAs stays nil).
func loadCABundles(ups []Upstream) error {
	for i, u := range ups {
		if u.CABundle == "" {
			continue
		}
		pem, err := os.ReadFile(u.CABundle)
		if err != nil {
			return &ValidationError{
				Field:   fmt.Sprintf("upstreams[%d].ca_bundle", i),
				Message: fmt.Sprintf("cannot read PEM file %q: %v — remediation: set ca_bundle to a readable PEM file path, or omit the field to use system roots", u.CABundle, err),
			}
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return &ValidationError{
				Field:   fmt.Sprintf("upstreams[%d].ca_bundle", i),
				Message: fmt.Sprintf("file %q contains no PEM-encoded certificates — remediation: provide a file with one or more PEM CERTIFICATE blocks, or omit the field to use system roots", u.CABundle),
			}
		}
		ups[i].RootCAs = pool
	}
	return nil
}

// sourceMessages holds the per-kind error text for validateSources.
type sourceMessages struct {
	emptyList string // field present but zero entries
	emptyID   string // an entry has an empty id
	emptyPath string // an entry has an empty path
}

// validateSources checks one optional list-source field. A nil slice is
// valid; a non-nil empty slice, an empty id or path, or a duplicate id is
// a ValidationError. Per entry the order is id, path, then duplicate.
func validateSources(field string, srcs []hostlist.Source, msg sourceMessages) error {
	if srcs != nil && len(srcs) == 0 {
		return &ValidationError{Field: field, Message: msg.emptyList}
	}
	seen := make(map[string]int, len(srcs))
	for i, s := range srcs {
		if s.ID == "" {
			return &ValidationError{Field: fmt.Sprintf("%s[%d].id", field, i), Message: msg.emptyID}
		}
		if s.Path == "" {
			return &ValidationError{Field: fmt.Sprintf("%s[%d].path", field, i), Message: msg.emptyPath}
		}
		if prev, dup := seen[s.ID]; dup {
			return &ValidationError{
				Field:   field,
				Message: fmt.Sprintf("duplicate id %q at index %d and %d — remediation: give each entry a unique id", s.ID, prev, i),
			}
		}
		seen[s.ID] = i
	}
	return nil
}

// ValidateListen checks a listen address: host:port as net.SplitHostPort
// splits it, with a canonical decimal port: ASCII digits only, no sign, no
// leading zero (except the single digit "0"), no service name. The port must
// be 1-65535, or 0-65535 when allowPortZero is true. Port 0 asks the kernel
// to pick a port. Only `ward serve --listen-addr` and `--dash-listen-addr`
// pass true; ward.yaml's listen: passes false. The host is not checked: an
// empty host (all interfaces), IPv4 and bracketed IPv6 literals (with or
// without a zone) and names are returned by net.SplitHostPort as they are,
// and the bind reports a bad host. It returns the port. A split failure is
// returned unwrapped (a *net.AddrError); a port failure is a plain error
// whose text names the port and the allowed range.
func ValidateListen(addr string, allowPortZero bool) (uint16, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	minPort := 1
	if allowPortZero {
		minPort = 0
	}
	bad := func() (uint16, error) {
		return 0, fmt.Errorf("port %q is not a decimal number from %d to 65535 (digits only, no sign or leading zeros)", truncateEcho(port, 64), minPort)
	}
	if len(port) < 1 || len(port) > 5 {
		return bad()
	}
	// States the canonical-form rule explicitly (ParseUint would also reject
	// these); the length guard above must stay, since port[0] below panics on "".
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return bad()
		}
	}
	if port[0] == '0' && port != "0" {
		return bad()
	}
	v, err := strconv.ParseUint(port, 10, 16)
	if err != nil || (v == 0 && !allowPortZero) {
		return bad()
	}
	return uint16(v), nil
}

func (c Config) validate() error {
	if err := validateListenField(c.Listen); err != nil {
		return err
	}

	// log_level.
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return &ValidationError{
			Field:   "log_level",
			Message: fmt.Sprintf("must be one of debug|info|warn|error, got %q — remediation: set log_level to debug, info, warn or error, or omit it to use info", c.LogLevel),
		}
	}

	if err := validateUpstreams(c.Upstreams); err != nil {
		return err
	}

	// blocklists, allowlists, decoys: optional; if present, ≥1 valid entry.
	if err := validateSources("blocklists", c.Blocklists, sourceMessages{
		emptyList: "is empty — remediation: omit the field entirely to run ward as a pure DNS forwarder",
		emptyID:   "must not be empty — remediation: give each entry a unique logical name (used in attribution logs)",
		emptyPath: "must not be empty — remediation: set to a local file path containing hosts-file entries",
	}); err != nil {
		return err
	}
	if err := validateSources("allowlists", c.Allowlists, sourceMessages{
		emptyList: "is empty — remediation: omit the field entirely if you don't need allowlist overrides",
		emptyID:   "must not be empty — remediation: give each entry a unique logical name (used in attribution logs)",
		emptyPath: "must not be empty — remediation: set to a local file path containing hosts-format entries (the same syntaxes as blocklists)",
	}); err != nil {
		return err
	}
	if err := validateSources("decoys", c.Decoys, sourceMessages{
		emptyList: "is empty — remediation: omit the field entirely if you don't have decoys configured",
		emptyID:   "must not be empty — remediation: give each entry a unique logical name (used in alert logs)",
		emptyPath: "must not be empty — remediation: set to a local file path containing hosts-file or plain hostname entries",
	}); err != nil {
		return err
	}

	// model: optional. When present, exactly one of builtin / command.
	if c.Model != nil {
		if err := c.Model.validate(); err != nil {
			return err
		}
	}

	return validateTimeouts(c.Timeouts)
}

// validateListenField checks the listen field: required, then the host:port
// and port rules of ValidateListen.
func validateListenField(listen string) error {
	// listen: required; see ValidateListen for the host:port and port rules.
	if listen == "" {
		return &ValidationError{
			Field:   "listen",
			Message: "is required — remediation: set to host:port, e.g. \"127.0.0.1:5354\" (see ward.example.yaml)",
		}
	}
	if _, err := ValidateListen(listen, false); err != nil {
		if errors.As(err, new(*net.AddrError)) {
			return &ValidationError{
				Field:   "listen",
				Message: fmt.Sprintf("must be host:port, got %q: %v — remediation: write it as host:port, e.g. \"127.0.0.1:5354\"", listen, err),
			}
		}
		return &ValidationError{
			Field:   "listen",
			Message: fmt.Sprintf("%v — remediation: write the port as plain digits from 1 to 65535, e.g. \"127.0.0.1:5354\"; a kernel-picked port (0) is accepted only by ward serve --listen-addr", err),
		}
	}
	return nil
}

// validateUpstreams checks that upstreams is non-empty and every entry has a
// host:port address and a server_name.
func validateUpstreams(ups []Upstream) error {
	// upstreams: non-empty, each entry valid.
	if len(ups) == 0 {
		return &ValidationError{
			Field:   "upstreams",
			Message: "at least one upstream is required — remediation: add an entry with address and server_name",
		}
	}
	for i, u := range ups {
		if _, _, err := net.SplitHostPort(u.Address); err != nil {
			return &ValidationError{
				Field:   fmt.Sprintf("upstreams[%d].address", i),
				Message: fmt.Sprintf("must be host:port, got %q: %v — remediation: write it as host:port, e.g. \"9.9.9.9:853\"", u.Address, err),
			}
		}
		if u.ServerName == "" {
			return &ValidationError{
				Field:   fmt.Sprintf("upstreams[%d].server_name", i),
				Message: "must not be empty — remediation: set it to the TLS SNI name of the upstream, e.g. \"dns.quad9.net\"",
			}
		}
	}
	return nil
}

// validateTimeouts checks that all three timeouts are positive.
func validateTimeouts(t Timeouts) error {
	if t.Dial <= 0 {
		return &ValidationError{
			Field:   "timeouts.dial",
			Message: "must be > 0 — remediation: use a positive duration, e.g. \"3s\"",
		}
	}
	if t.Query <= 0 {
		return &ValidationError{
			Field:   "timeouts.query",
			Message: "must be > 0 — remediation: use a positive duration, e.g. \"2s\"",
		}
	}
	if t.Shutdown <= 0 {
		return &ValidationError{
			Field:   "timeouts.shutdown",
			Message: "must be > 0 — remediation: use a positive duration, e.g. \"5s\"",
		}
	}

	return nil
}

// parseLogBuffer turns a log_buffer size string ("256KiB", "4MiB") into
// bytes. An empty string means DefaultLogBufferBytes. Only whole KiB or
// MiB are accepted (case-sensitive unit, digits only), and the result must
// be within [MinLogBufferBytes, MaxLogBufferBytes].
func parseLogBuffer(raw string) (int, error) {
	if raw == "" {
		return DefaultLogBufferBytes, nil
	}
	echo := truncateEcho(raw, 64)
	minStr, maxStr, defStr := FormatLogBuffer(MinLogBufferBytes), FormatLogBuffer(MaxLogBufferBytes), FormatLogBuffer(DefaultLogBufferBytes)
	formatErr := &ValidationError{
		Field:   "log_buffer",
		Message: fmt.Sprintf("must be a whole number of KiB or MiB, got %q — remediation: write log_buffer as digits followed by KiB or MiB, e.g. \"4MiB\", or omit it to use %s", echo, defStr),
	}
	rangeErr := &ValidationError{
		Field:   "log_buffer",
		Message: fmt.Sprintf("must be from %s to %s, got %q — remediation: set log_buffer between %s and %s, e.g. \"4MiB\", or omit it to use %s; to cut log volume instead, set log_level: warn", minStr, maxStr, echo, minStr, maxStr, defStr),
	}
	var digits string
	var unit int64
	switch {
	case strings.HasSuffix(raw, "KiB"):
		digits, unit = strings.TrimSuffix(raw, "KiB"), 1<<10
	case strings.HasSuffix(raw, "MiB"):
		digits, unit = strings.TrimSuffix(raw, "MiB"), 1<<20
	default:
		return 0, formatErr
	}
	if digits == "" {
		return 0, formatErr
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, formatErr
		}
	}
	n, err := strconv.ParseInt(digits, 10, 32)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, rangeErr
		}
		return 0, formatErr
	}
	v := n * unit
	if v < MinLogBufferBytes || v > MaxLogBufferBytes {
		return 0, rangeErr
	}
	return int(v), nil
}

// truncateEcho caps a user-supplied value echoed into an error message at
// max bytes, cutting on a rune boundary.
func truncateEcho(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && s[max]&0xC0 == 0x80 { // s[max] is a continuation byte
		max--
	}
	return s[:max] + "…"
}

// validate enforces "exactly one of builtin / command" on a present model:
// stanza. Builtin is matched exactly (lowercase) so a typo fails loudly
// instead of silently selecting something else.
func (m ModelConfig) validate() error {
	hasBuiltin := m.Builtin != ""
	hasCommand := len(m.Command) > 0
	switch {
	case hasBuiltin && hasCommand:
		return &ValidationError{
			Field:   "model",
			Message: "builtin and command are both set — remediation: keep builtin: \"lexical\" for the in-process detector, or keep command: [...] for a sibling adapter, not both",
		}
	case hasBuiltin:
		if m.Builtin != ModelBuiltinLexical {
			return &ValidationError{
				Field:   "model.builtin",
				Message: fmt.Sprintf("unknown built-in detector %q — remediation: set model.builtin to %q (the only built-in detector, lowercase), or remove it and set model.command for a sibling adapter", truncateEcho(m.Builtin, 64), ModelBuiltinLexical),
			}
		}
		if len(m.Env) > 0 {
			return &ValidationError{
				Field:   "model.env",
				Message: "applies only to model.command — remediation: remove model.env when using model.builtin (the built-in detector runs in-process and spawns nothing)",
			}
		}
		return nil
	case hasCommand:
		return nil
	default:
		return &ValidationError{
			Field:   "model.command",
			Message: "must not be empty when model: is present and model.builtin is unset — remediation: set model.builtin to \"lexical\" for the built-in detector, or model.command to the argv for the sibling adapter (e.g. [\"/usr/local/bin/llama-classifier\", \"--model\", \"/path/to/gemma.gguf\"]), or remove the model: stanza to run fast-path-only",
		}
	}
}

func parseBlockResponse(raw *rawBlockResponse) (BlockResponseConfig, error) {
	if raw == nil {
		return BlockResponseConfig{
			Mode: BlockResponseModeAddress,
			A:    netip.MustParseAddr("0.0.0.0"),
			AAAA: netip.MustParseAddr("::"),
		}, nil
	}
	var br BlockResponseConfig
	switch BlockResponseMode(raw.Mode) {
	case "", BlockResponseModeAddress:
		br.Mode = BlockResponseModeAddress
		if raw.A == "" {
			br.A = netip.MustParseAddr("0.0.0.0")
		} else {
			a, err := netip.ParseAddr(raw.A)
			if err != nil || !a.Is4() {
				return BlockResponseConfig{}, &ValidationError{
					Field:   "block_response.a",
					Message: fmt.Sprintf("must be a valid IPv4 address, got %q — remediation: use an IPv4 address such as \"0.0.0.0\", or omit the field", raw.A),
				}
			}
			br.A = a
		}
		if raw.AAAA == "" {
			br.AAAA = netip.MustParseAddr("::")
		} else {
			a, err := netip.ParseAddr(raw.AAAA)
			if err != nil || !a.Is6() || a.Is4In6() {
				return BlockResponseConfig{}, &ValidationError{
					Field:   "block_response.aaaa",
					Message: fmt.Sprintf("must be a valid IPv6 address, got %q — remediation: use an IPv6 address such as \"::\", or omit the field", raw.AAAA),
				}
			}
			br.AAAA = a
		}
	case BlockResponseModeNXDOMAIN:
		br.Mode = BlockResponseModeNXDOMAIN
		if raw.A != "" {
			return BlockResponseConfig{}, &ValidationError{
				Field:   "block_response.a",
				Message: "must be empty when block_response.mode = \"nxdomain\" — remediation: remove the field or switch mode to \"address\"",
			}
		}
		if raw.AAAA != "" {
			return BlockResponseConfig{}, &ValidationError{
				Field:   "block_response.aaaa",
				Message: "must be empty when block_response.mode = \"nxdomain\" — remediation: remove the field or switch mode to \"address\"",
			}
		}
	default:
		return BlockResponseConfig{}, &ValidationError{
			Field:   "block_response.mode",
			Message: fmt.Sprintf("must be \"address\" or \"nxdomain\", got %q — remediation: set block_response.mode to \"address\" or \"nxdomain\", or omit it to use \"address\"", raw.Mode),
		}
	}
	return br, nil
}
