// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"protocolward.ai/ward/internal/config"
)

// writeFile writes content to a path under t.TempDir() with the given name and
// returns the path. Used by export tests that reference a fixture file via
// decoys[].path; symmetric with writePEM (ca_bundle) and writeYAML (root yaml).
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

// helper writes a YAML string to a temp file and returns its path.
func writeYAML(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "ward*.yaml")
	if err != nil {
		t.Fatalf("create temp: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	f.Close()
	return f.Name()
}

func TestLoad_ValidFull(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5353"
log_level: "debug"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
timeouts:
  dial: "3s"
  query: "2s"
  shutdown: "5s"
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Listen != "127.0.0.1:5353" {
		t.Errorf("listen: got %q", cfg.Listen)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("log_level: got %q", cfg.LogLevel)
	}
	if len(cfg.Upstreams) != 1 {
		t.Errorf("upstreams: got %d", len(cfg.Upstreams))
	}
}

func TestLoad_BehavioralDefaults(t *testing.T) {
	// listen is required (no default); other fields fall back to behavioral defaults.
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("default log_level: got %q", cfg.LogLevel)
	}
	if cfg.Timeouts.Dial.String() != "3s" {
		t.Errorf("default dial timeout: got %q", cfg.Timeouts.Dial)
	}
	if cfg.Timeouts.Query.String() != "2s" {
		t.Errorf("default query timeout: got %q", cfg.Timeouts.Query)
	}
	if cfg.Timeouts.Shutdown.String() != "5s" {
		t.Errorf("default shutdown timeout: got %q", cfg.Timeouts.Shutdown)
	}
}

func TestLoad_MissingListen_Errors(t *testing.T) {
	// listen has no in-code default; omitting it must fail validation.
	path := writeYAML(t, `
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected ValidationError, got %T: %v", err, err)
	}
	if ve.Field != "listen" {
		t.Errorf("expected field=listen, got %q", ve.Field)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := config.Load(filepath.Join(t.TempDir(), "nonexistent.yaml"))
	var mfe *config.MissingFileError
	if !errors.As(err, &mfe) {
		t.Errorf("expected MissingFileError, got %T: %v", err, err)
	}
}

func TestLoad_UnparseableFile(t *testing.T) {
	// ":::not yaml:::" is valid YAML (a bare key); use a string that actually
	// triggers a yaml.v3 parse error.
	path := writeYAML(t, "key: [unclosed")
	_, err := config.Load(path)
	var pfe *config.ParseError
	if !errors.As(err, &pfe) {
		t.Errorf("expected ParseError, got %T: %v", err, err)
	}
}

func TestLoad_InvalidValue_EmptyUpstreams(t *testing.T) {
	path := writeYAML(t, `listen: "127.0.0.1:5353"`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Errorf("expected ValidationError, got %T: %v", err, err)
	}
}

func TestLoad_InvalidValue_BadLogLevel(t *testing.T) {
	path := writeYAML(t, `
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
log_level: "verbose"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Errorf("expected ValidationError, got %T: %v", err, err)
	}
}

func TestLoad_InvalidValue_BadListenPort(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:99999"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Errorf("expected ValidationError for out-of-range port, got %T: %v", err, err)
	}
}

func TestLoad_InvalidValue_MissingServerName(t *testing.T) {
	path := writeYAML(t, `
upstreams:
  - address: "9.9.9.9:853"
    server_name: ""
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Errorf("expected ValidationError for missing server_name, got %T: %v", err, err)
	}
}

func TestLoad_InvalidValue_ZeroDial(t *testing.T) {
	path := writeYAML(t, `
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
timeouts:
  dial: "0s"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Errorf("expected ValidationError for zero dial timeout, got %T: %v", err, err)
	}
}

func TestLoad_Blocklists_Omitted(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Blocklists != nil {
		t.Errorf("expected nil, got %v", cfg.Blocklists)
	}
}

func TestLoad_Blocklists_EmptyArray_Errors(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
blocklists: []
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected ValidationError, got %T: %v", err, err)
	}
	if ve.Field != "blocklists" {
		t.Errorf("field: got %q, want \"blocklists\"", ve.Field)
	}
}

func TestLoad_Blocklists_Happy(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
blocklists:
  - id: "oisd"
    path: "./blocklists/oisd.txt"
  - id: "hagezi"
    path: "./blocklists/hagezi.txt"
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Blocklists) != 2 {
		t.Fatalf("len: got %d, want 2", len(cfg.Blocklists))
	}
	if cfg.Blocklists[0].ID != "oisd" || cfg.Blocklists[0].Path != "./blocklists/oisd.txt" {
		t.Errorf("[0]: got %+v", cfg.Blocklists[0])
	}
}

func TestLoad_Blocklists_EmptyID_Errors(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
blocklists:
  - id: ""
    path: "./blocklists/oisd.txt"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) || ve.Field != "blocklists[0].id" {
		t.Errorf("expected ValidationError on blocklists[0].id, got %v", err)
	}
}

func TestLoad_Blocklists_EmptyPath_Errors(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
blocklists:
  - id: "oisd"
    path: ""
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) || ve.Field != "blocklists[0].path" {
		t.Errorf("expected ValidationError on blocklists[0].path, got %v", err)
	}
}

func TestLoad_Blocklists_DuplicateID_Errors(t *testing.T) {
	path := writeYAML(t, `
listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
blocklists:
  - id: "dup"
    path: "./a.txt"
  - id: "dup"
    path: "./b.txt"
`)
	_, err := config.Load(path)
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected ValidationError, got %T: %v", err, err)
	}
	if ve.Field != "blocklists" {
		t.Errorf("field: got %q, want \"blocklists\"", ve.Field)
	}
}

// ---------------------------------------------------------------------------
// helpers for the allowlist + block_response tests (T5)
// ---------------------------------------------------------------------------

// baseYAML returns the minimum-valid config without optional sections.
func baseYAML() string {
	return `listen: "127.0.0.1:5354"
log_level: "info"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
timeouts:
  dial:     "3s"
  query:    "2s"
  shutdown: "5s"
`
}

func loadYAMLString(t *testing.T, y string) (config.Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ward.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return config.Load(p)
}

func mustLoadYAMLString(t *testing.T, y string) config.Config {
	t.Helper()
	cfg, err := loadYAMLString(t, y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func assertValidationField(t *testing.T, err error, wantField string) {
	t.Helper()
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v; want *ValidationError", err)
	}
	if ve.Field != wantField {
		t.Errorf("ValidationError.Field = %q want %q (msg: %s)", ve.Field, wantField, ve.Message)
	}
}

// ---------------------------------------------------------------------------
// allowlist tests
// ---------------------------------------------------------------------------

func TestLoad_Allowlists_Omitted(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	if cfg.Allowlists != nil {
		t.Errorf("expected nil Allowlists, got %v", cfg.Allowlists)
	}
}

func TestLoad_Allowlists_EmptyArray_Errors(t *testing.T) {
	y := baseYAML() + "allowlists: []\n"
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "allowlists")
}

func TestLoad_Allowlists_Happy(t *testing.T) {
	y := baseYAML() + `
allowlists:
  - id: "my"
    path: "./allow1.txt"
  - id: "vendor"
    path: "./allow2.txt"
`
	cfg := mustLoadYAMLString(t, y)
	if len(cfg.Allowlists) != 2 || cfg.Allowlists[0].ID != "my" || cfg.Allowlists[1].Path != "./allow2.txt" {
		t.Errorf("Allowlists: %+v", cfg.Allowlists)
	}
}

func TestLoad_Allowlists_DuplicateID_Errors(t *testing.T) {
	y := baseYAML() + `
allowlists:
  - id: "x"
    path: "./a.txt"
  - id: "x"
    path: "./b.txt"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "allowlists")
}

func TestLoad_Allowlists_EmptyID_Errors(t *testing.T) {
	y := baseYAML() + `
allowlists:
  - id: ""
    path: "./a.txt"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "allowlists[0].id")
}

func TestLoad_Allowlists_EmptyPath_Errors(t *testing.T) {
	y := baseYAML() + `
allowlists:
  - id: "x"
    path: ""
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "allowlists[0].path")
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("want *config.ValidationError, got %T: %v", err, err)
	}
	if strings.Contains(ve.Message, "plain hostname") {
		t.Errorf("allowlists path remediation names a format hostlist rejects: %s", ve.Message)
	}
	if !strings.Contains(ve.Message, "hosts-format") {
		t.Errorf("allowlists path remediation should name hosts-format entries: %s", ve.Message)
	}
}

// ---------------------------------------------------------------------------
// block_response tests
// ---------------------------------------------------------------------------

func TestLoad_BlockResponse_Omitted_Defaults(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	if cfg.BlockResponse.Mode != config.BlockResponseModeAddress {
		t.Errorf("Mode = %q want address", cfg.BlockResponse.Mode)
	}
	if cfg.BlockResponse.A.String() != "0.0.0.0" {
		t.Errorf("A = %q want 0.0.0.0", cfg.BlockResponse.A.String())
	}
	if cfg.BlockResponse.AAAA.String() != "::" {
		t.Errorf("AAAA = %q want ::", cfg.BlockResponse.AAAA.String())
	}
}

func TestLoad_BlockResponse_AddressMode_Custom(t *testing.T) {
	y := baseYAML() + `
block_response:
  mode: "address"
  a:    "10.0.0.1"
  aaaa: "fd00::1"
`
	cfg := mustLoadYAMLString(t, y)
	if cfg.BlockResponse.A.String() != "10.0.0.1" || cfg.BlockResponse.AAAA.String() != "fd00::1" {
		t.Errorf("BlockResponse = %+v", cfg.BlockResponse)
	}
}

func TestLoad_BlockResponse_NXDOMAIN_Mode(t *testing.T) {
	y := baseYAML() + "block_response:\n  mode: \"nxdomain\"\n"
	cfg := mustLoadYAMLString(t, y)
	if cfg.BlockResponse.Mode != config.BlockResponseModeNXDOMAIN {
		t.Errorf("Mode = %q want nxdomain", cfg.BlockResponse.Mode)
	}
	if cfg.BlockResponse.A.IsValid() || cfg.BlockResponse.AAAA.IsValid() {
		t.Errorf("A/AAAA must be zero in nxdomain mode: %+v", cfg.BlockResponse)
	}
}

func TestLoad_BlockResponse_NXDOMAIN_WithIP_Errors(t *testing.T) {
	y := baseYAML() + `
block_response:
  mode: "nxdomain"
  a:    "10.0.0.1"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "block_response.a")
}

func TestLoad_BlockResponse_InvalidIP_Errors(t *testing.T) {
	y := baseYAML() + `
block_response:
  mode: "address"
  a:    "not-an-ip"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "block_response.a")
}

func TestLoad_BlockResponse_InvalidMode_Errors(t *testing.T) {
	y := baseYAML() + `
block_response:
  mode: "weird"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "block_response.mode")
}

// ---------------------------------------------------------------------------
// upstream ca_bundle tests (dns-forward slice)
// ---------------------------------------------------------------------------

// writePEM writes a minimal valid PEM-encoded self-signed cert to a temp file
// and returns the path. Used by the ca_bundle test cases.
func writePEM(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write pem: %v", err)
	}
	return p
}

// validPEM returns a self-signed cert PEM block sufficient to be appended to
// an *x509.CertPool. Generated once at test-package init from an ephemeral
// ECDSA key — see ca_bundle_helper_test.go.
//
// Tests use this via writePEM(t, validPEM()) so each test gets its own file.

func TestLoad_Upstream_CABundle_Omitted_OK(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	if cfg.Upstreams[0].CABundle != "" {
		t.Errorf("CABundle should be empty when omitted, got %q", cfg.Upstreams[0].CABundle)
	}
	if cfg.Upstreams[0].RootCAs != nil {
		t.Errorf("RootCAs should be nil when ca_bundle omitted, got non-nil")
	}
}

func TestLoad_Upstream_CABundle_Happy(t *testing.T) {
	pem := writePEM(t, validPEM())
	y := `listen: "127.0.0.1:5354"
log_level: "info"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
    ca_bundle: "` + pem + `"
timeouts:
  dial:     "3s"
  query:    "2s"
  shutdown: "5s"
`
	cfg, err := loadYAMLString(t, y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstreams[0].CABundle != pem {
		t.Errorf("CABundle: got %q want %q", cfg.Upstreams[0].CABundle, pem)
	}
	if cfg.Upstreams[0].RootCAs == nil {
		t.Fatal("RootCAs: expected non-nil *x509.CertPool")
	}
}

func TestLoad_Upstream_CABundle_MissingFile_Errors(t *testing.T) {
	y := `listen: "127.0.0.1:5354"
log_level: "info"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
    ca_bundle: "/nonexistent/path/to/ca.pem"
timeouts:
  dial:     "3s"
  query:    "2s"
  shutdown: "5s"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "upstreams[0].ca_bundle")
}

func TestLoad_Upstream_CABundle_NoPEMCerts_Errors(t *testing.T) {
	bogus := writePEM(t, "this is not a PEM file at all\n")
	y := `listen: "127.0.0.1:5354"
log_level: "info"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
    ca_bundle: "` + bogus + `"
timeouts:
  dial:     "3s"
  query:    "2s"
  shutdown: "5s"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "upstreams[0].ca_bundle")
}

// ---------------------------------------------------------------------------
// decoys tests (decoy-tripwire slice)
// ---------------------------------------------------------------------------

func TestLoad_Decoys_Omitted(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	if cfg.Decoys != nil {
		t.Errorf("decoys omitted: got %v want nil", cfg.Decoys)
	}
}

func TestLoad_Decoys_EmptyArray_Errors(t *testing.T) {
	y := baseYAML() + "decoys: []\n"
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "decoys")
}

func TestLoad_Decoys_Happy(t *testing.T) {
	y := baseYAML() + `
decoys:
  - id: "primary"
    path: "/tmp/decoys.txt"
`
	cfg := mustLoadYAMLString(t, y)
	if len(cfg.Decoys) != 1 {
		t.Fatalf("decoys: got %d, want 1", len(cfg.Decoys))
	}
	if cfg.Decoys[0].ID != "primary" || cfg.Decoys[0].Path != "/tmp/decoys.txt" {
		t.Errorf("decoys[0]: got %+v", cfg.Decoys[0])
	}
}

func TestLoad_Decoys_EmptyID_Errors(t *testing.T) {
	y := baseYAML() + `
decoys:
  - id: ""
    path: "/tmp/decoys.txt"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "decoys[0].id")
}

func TestLoad_Decoys_EmptyPath_Errors(t *testing.T) {
	y := baseYAML() + `
decoys:
  - id: "primary"
    path: ""
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "decoys[0].path")
}

func TestLoad_Decoys_DuplicateID_Errors(t *testing.T) {
	y := baseYAML() + `
decoys:
  - id: "primary"
    path: "/tmp/a.txt"
  - id: "primary"
    path: "/tmp/b.txt"
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "decoys")
}

// ---------------------------------------------------------------------------
// Export tests (config-export-decoy-scrub slice)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// model tests (SP10c T1)
// ---------------------------------------------------------------------------

func TestLoad_Model_Omitted(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	if cfg.Model != nil {
		t.Errorf("Model = %+v; want nil when stanza is absent (fast-path-only)", cfg.Model)
	}
}

func TestLoad_Model_Happy_CommandOnly(t *testing.T) {
	y := baseYAML() + `model:
  command: ["/usr/local/bin/llama-classifier", "--model", "/path/to/gemma.gguf"]
`
	cfg := mustLoadYAMLString(t, y)
	if cfg.Model == nil {
		t.Fatal("Model = nil; want populated")
	}
	want := []string{"/usr/local/bin/llama-classifier", "--model", "/path/to/gemma.gguf"}
	if len(cfg.Model.Command) != len(want) {
		t.Fatalf("Command len = %d want %d (%v)", len(cfg.Model.Command), len(want), cfg.Model.Command)
	}
	for i := range want {
		if cfg.Model.Command[i] != want[i] {
			t.Errorf("Command[%d] = %q want %q", i, cfg.Model.Command[i], want[i])
		}
	}
	if cfg.Model.Env != nil {
		t.Errorf("Env = %v; want nil when env stanza absent", cfg.Model.Env)
	}
}

func TestLoad_Model_Happy_WithEnv(t *testing.T) {
	y := baseYAML() + `model:
  command: ["/bin/echo", "hi"]
  env: ["LLAMA_THREADS=4", "TMPDIR=/var/tmp"]
`
	cfg := mustLoadYAMLString(t, y)
	if cfg.Model == nil {
		t.Fatal("Model = nil; want populated")
	}
	if len(cfg.Model.Env) != 2 || cfg.Model.Env[0] != "LLAMA_THREADS=4" || cfg.Model.Env[1] != "TMPDIR=/var/tmp" {
		t.Errorf("Env = %v; want [LLAMA_THREADS=4 TMPDIR=/var/tmp]", cfg.Model.Env)
	}
}

func TestLoad_Model_EmptyCommand_Errors(t *testing.T) {
	y := baseYAML() + `model:
  command: []
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "model.command")
}

func TestLoad_Model_PresentNoCommand_Errors(t *testing.T) {
	// `model:` present but no command key at all → still must error.
	y := baseYAML() + `model:
  env: ["FOO=bar"]
`
	_, err := loadYAMLString(t, y)
	assertValidationField(t, err, "model.command")
}

func TestLoad_Model_Builtin_Validation(t *testing.T) {
	cases := []struct {
		name      string
		stanza    string
		wantField string // "" = must load
	}{
		{"builtin_lexical", "model:\n  builtin: lexical\n", ""},
		{"builtin_lexical_quoted", "model:\n  builtin: \"lexical\"\n", ""},
		{"builtin_lexical_flow", "model: {builtin: lexical}\n", ""},
		{"builtin_and_command", "model:\n  builtin: lexical\n  command: [\"/bin/cat\"]\n", "model"},
		{"builtin_unknown", "model:\n  builtin: gemma\n", "model.builtin"},
		{"builtin_wrong_case", "model:\n  builtin: Lexical\n", "model.builtin"},
		{"builtin_with_env", "model:\n  builtin: lexical\n  env: [\"FOO=bar\"]\n", "model.env"},
		{"neither_env_only", "model:\n  env: [\"FOO=bar\"]\n", "model.command"},
		{"empty_map", "model: {}\n", "model.command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadYAMLString(t, baseYAML()+tc.stanza)
			if tc.wantField == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.Model == nil || cfg.Model.Builtin != config.ModelBuiltinLexical || len(cfg.Model.Command) != 0 {
					t.Errorf("Model = %+v, want Builtin=%q and no Command", cfg.Model, config.ModelBuiltinLexical)
				}
				return
			}
			assertValidationField(t, err, tc.wantField)
			var ve *config.ValidationError
			if errors.As(err, &ve) && !strings.Contains(ve.Message, "remediation:") {
				t.Errorf("message lacks remediation (invariant 8): %s", ve.Message)
			}
		})
	}
}

// (i) An unknown model.builtin value is echoed in the validation message,
// but bounded so a hostile or accidental megabyte value cannot flood logs.
func TestLoad_Model_Builtin_UnknownValueEchoTruncated(t *testing.T) {
	_, err := loadYAMLString(t, baseYAML()+"model:\n  builtin: "+strings.Repeat("z", 5000)+"\n")
	assertValidationField(t, err, "model.builtin")
	var ve *config.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v, want *ValidationError", err)
	}
	if len(ve.Message) > 600 {
		t.Errorf("message len = %d, want the echoed value bounded (~64 bytes)", len(ve.Message))
	}
	if strings.Contains(ve.Message, strings.Repeat("z", 100)) {
		t.Errorf("message echoes more than ~64 bytes of the value")
	}
	if !strings.Contains(ve.Message, "remediation:") {
		t.Errorf("message lacks remediation: %s", ve.Message)
	}
}

// The shipped example must stay loadable and must turn the detector on —
// new users get flags out of the box (flags are never enforced).
func TestLoad_ExampleConfig_ShipsBuiltinDetector(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "ward.example.yaml"))
	if err != nil {
		t.Fatalf("ward.example.yaml must load: %v", err)
	}
	if cfg.Model == nil || cfg.Model.Builtin != config.ModelBuiltinLexical {
		t.Errorf("example Model = %+v, want builtin %q", cfg.Model, config.ModelBuiltinLexical)
	}
}

// The ward.example.yaml log_buffer line spells the default and the accepted
// range by hand; pin both to the constants so a change cannot leave the most
// operator-visible copy stale.
func TestExampleYAML_LogBufferFiguresMatchConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "ward.example.yaml"))
	if err != nil {
		t.Fatalf("read ward.example.yaml: %v", err)
	}
	var matches []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
		if strings.HasPrefix(trimmed, "log_buffer:") {
			matches = append(matches, line)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("found %d log_buffer: lines in ward.example.yaml (commented or not), want exactly 1", len(matches))
	}
	line := matches[0]
	const hint = "update ward.example.yaml, and also the same figures in " +
		"docs/engineering/architecture.md (the async log writer paragraph) and " +
		"the internal/config row of docs/engineering/testing.md"
	wantValue := `log_buffer: "` + config.FormatLogBuffer(config.DefaultLogBufferBytes) + `"`
	if !strings.Contains(line, wantValue) {
		t.Errorf("ward.example.yaml line %q lacks the example value %q; %s", line, wantValue, hint)
	}
	wantRange := ", " + config.FormatLogBuffer(config.MinLogBufferBytes) + "-" +
		config.FormatLogBuffer(config.MaxLogBufferBytes) + " ("
	if !strings.Contains(line, wantRange) {
		t.Errorf("ward.example.yaml line %q lacks the range %q; %s", line, wantRange, hint)
	}
}

func TestExport_OmitsDecoys(t *testing.T) {
	p := writeFile(t, "decoys.txt", "0.0.0.0 leak-sentinel.test\n")
	y := `listen: "127.0.0.1:5354"
log_level: "info"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
timeouts:
  dial: "3s"
  query: "2s"
  shutdown: "5s"
decoys:
  - id: "primary"
    path: "` + p + `"
`
	cfg, err := loadYAMLString(t, y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	out, err := config.Export(cfg)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "leak-sentinel.test") {
		t.Errorf("export leaks decoy hostname; output:\n%s", s)
	}
	if strings.Contains(s, "decoys:") {
		t.Errorf("export contains decoys: section; output:\n%s", s)
	}
}

func TestExport_RoundTrip_PreservesNonDecoyFields(t *testing.T) {
	y := `listen: "127.0.0.1:5354"
log_level: "debug"
log_buffer: "2048KiB"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
timeouts:
  dial: "7s"
  query: "4s"
  shutdown: "9s"
block_response:
  mode: "nxdomain"
`
	orig, err := loadYAMLString(t, y)
	if err != nil {
		t.Fatalf("Load orig: %v", err)
	}
	out, err := config.Export(orig)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	p := filepath.Join(t.TempDir(), "round.yaml")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	reloaded, err := config.Load(p)
	if err != nil {
		t.Fatalf("Load reloaded: %v", err)
	}
	if reloaded.Listen != orig.Listen {
		t.Errorf("listen: got %q want %q", reloaded.Listen, orig.Listen)
	}
	if reloaded.LogLevel != orig.LogLevel {
		t.Errorf("log_level: got %q want %q", reloaded.LogLevel, orig.LogLevel)
	}
	if reloaded.LogBuffer != orig.LogBuffer {
		t.Errorf("log_buffer: got %d want %d", reloaded.LogBuffer, orig.LogBuffer)
	}
	if reloaded.Timeouts.Dial != orig.Timeouts.Dial {
		t.Errorf("dial: got %v want %v", reloaded.Timeouts.Dial, orig.Timeouts.Dial)
	}
	if reloaded.Timeouts.Query != orig.Timeouts.Query {
		t.Errorf("query: got %v want %v", reloaded.Timeouts.Query, orig.Timeouts.Query)
	}
	if reloaded.Timeouts.Shutdown != orig.Timeouts.Shutdown {
		t.Errorf("shutdown: got %v want %v", reloaded.Timeouts.Shutdown, orig.Timeouts.Shutdown)
	}
	if reloaded.BlockResponse.Mode != orig.BlockResponse.Mode {
		t.Errorf("block_response.mode: got %q want %q", reloaded.BlockResponse.Mode, orig.BlockResponse.Mode)
	}
}

func TestExport_DefaultBlockResponse_OmittedFromOutput(t *testing.T) {
	cfg := mustLoadYAMLString(t, baseYAML())
	out, err := config.Export(cfg)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if strings.Contains(string(out), "block_response") {
		t.Errorf("default block_response should be omitted from export; got:\n%s", string(out))
	}
}

// TestLoad_CABundleErrorAfterOtherValidation pins the precedence: ca_bundle
// files are read only after all other validation passes.
func TestLoad_CABundleErrorAfterOtherValidation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	_, err := loadYAMLString(t, `listen: "127.0.0.1:5354"
upstreams:
  - address: "9.9.9.9:853"
    server_name: "dns.quad9.net"
    ca_bundle: "`+missing+`"
  - address: "1.1.1.1:853"
`)
	assertValidationField(t, err, "upstreams[1].server_name")
}

const listenPortRemediation = " — remediation: write the port as plain digits from 1 to 65535, e.g. \"127.0.0.1:5354\"; a kernel-picked port (0) is accepted only by ward serve --listen-addr"

func listenPortMsg(port string) string {
	return `config validation error: field "listen": port "` + port + `" is not a decimal number from 1 to 65535 (digits only, no sign or leading zeros)` + listenPortRemediation
}

func TestLoad_Listen_PortForms(t *testing.T) {
	const upstreams = "\nupstreams:\n  - address: \"9.9.9.9:853\"\n    server_name: \"dns.quad9.net\"\n"
	load := func(t *testing.T, addr string) error {
		t.Helper()
		_, err := config.Load(writeYAML(t, "listen: \""+addr+"\""+upstreams))
		return err
	}
	for _, addr := range []string{"127.0.0.1:5354", "127.0.0.1:1", "127.0.0.1:65535", ":5354", "[::1]:5354", "localhost:5354"} {
		t.Run("accept/"+addr, func(t *testing.T) {
			if err := load(t, addr); err != nil {
				t.Fatalf("Load(%q): unexpected error: %v", addr, err)
			}
		})
	}
	rejects := []struct{ addr, port string }{
		{"127.0.0.1:+53", "+53"},
		{"127.0.0.1:053", "053"},
		{"127.0.0.1:0", "0"},
		{"127.0.0.1:00", "00"},
		{"127.0.0.1:-0", "-0"},
		{"127.0.0.1:65536", "65536"},
		{"127.0.0.1:99999", "99999"},
		{"127.0.0.1:", ""},
		{"127.0.0.1:dns", "dns"},
		{"127.0.0.1:５３", "５３"},
	}
	for _, tc := range rejects {
		t.Run("reject/"+tc.addr, func(t *testing.T) {
			err := load(t, tc.addr)
			var ve *config.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("Load(%q) err = %v, want *ValidationError", tc.addr, err)
			}
			if ve.Field != "listen" {
				t.Errorf("Field = %q, want listen", ve.Field)
			}
			if got, want := err.Error(), listenPortMsg(tc.port); got != want {
				t.Errorf("message:\n got %q\nwant %q", got, want)
			}
		})
	}
	for _, addr := range []string{"nonsense", "::1:53"} {
		t.Run("split/"+addr, func(t *testing.T) {
			err := load(t, addr)
			var ve *config.ValidationError
			if !errors.As(err, &ve) || ve.Field != "listen" {
				t.Fatalf("Load(%q) err = %v, want listen *ValidationError", addr, err)
			}
			_, _, splitErr := net.SplitHostPort(addr)
			want := fmt.Sprintf("must be host:port, got %q: %v — remediation: write it as host:port, e.g. \"127.0.0.1:5354\"", addr, splitErr)
			if ve.Message != want {
				t.Errorf("split message:\n got %q\nwant %q", ve.Message, want)
			}
		})
	}
}

func TestValidateListen(t *testing.T) {
	portErr := func(port string, min int) string {
		return `port "` + port + `" is not a decimal number from ` + strconv.Itoa(min) + ` to 65535 (digits only, no sign or leading zeros)`
	}
	accepts := []struct {
		addr     string
		zeroOK   bool // only accepted when allowPortZero
		wantPort uint16
	}{
		{"127.0.0.1:5354", false, 5354},
		{":5354", false, 5354},
		{"[::1]:5354", false, 5354},
		{"localhost:5354", false, 5354},
		{"[fe80::1%lo0]:5354", false, 5354},
		{"127.0.0.1:1", false, 1},
		{"127.0.0.1:65535", false, 65535},
		{"127.0.0.1:0", true, 0},
		{"[::1]:0", true, 0},
	}
	for _, tc := range accepts {
		for _, allow := range []bool{false, true} {
			t.Run(tc.addr+"/allow="+strconv.FormatBool(allow), func(t *testing.T) {
				p, err := config.ValidateListen(tc.addr, allow)
				if tc.zeroOK && !allow {
					if err == nil || err.Error() != portErr("0", 1) {
						t.Fatalf("err = %v, want %q", err, portErr("0", 1))
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if p != tc.wantPort {
					t.Errorf("port = %d, want %d", p, tc.wantPort)
				}
				_, split, _ := net.SplitHostPort(tc.addr)
				if got := strconv.FormatUint(uint64(p), 10); got != split {
					t.Errorf("canonical spelling %q != split port %q", got, split)
				}
			})
		}
	}
	rejects := []string{"00", "053", "0080", "+53", "-1", "-0", "65536", "99999", "123456", "", "dns", " 53", "５３"}
	for _, port := range rejects {
		for _, allow := range []bool{false, true} {
			min := 1
			if allow {
				min = 0
			}
			t.Run("reject/"+port+"/allow="+strconv.FormatBool(allow), func(t *testing.T) {
				_, err := config.ValidateListen("127.0.0.1:"+port, allow)
				if err == nil || err.Error() != portErr(port, min) {
					t.Fatalf("err = %v, want %q", err, portErr(port, min))
				}
				if errors.As(err, new(*net.AddrError)) {
					t.Errorf("port failure must not be a *net.AddrError")
				}
			})
		}
	}
	for _, addr := range []string{"nonsense", "::1:53", ""} {
		for _, allow := range []bool{false, true} {
			t.Run("split/"+addr+"/allow="+strconv.FormatBool(allow), func(t *testing.T) {
				_, err := config.ValidateListen(addr, allow)
				if !errors.As(err, new(*net.AddrError)) {
					t.Fatalf("err = %v, want *net.AddrError", err)
				}
			})
		}
	}
	t.Run("long port echo is truncated", func(t *testing.T) {
		long := strings.Repeat("9", 100)
		_, err := config.ValidateListen("127.0.0.1:"+long, true)
		if err == nil || err.Error() != portErr(long[:64]+"…", 0) {
			t.Fatalf("err = %v, want %q", err, portErr(long[:64]+"…", 0))
		}
	})
}

// withLogBuffer returns baseYAML plus one log_buffer line (raw is the YAML
// scalar, quoted or not, exactly as written).
func withLogBuffer(raw string) string {
	return baseYAML() + "log_buffer: " + raw + "\n"
}

func TestLoad_LogBuffer_Accepts(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want int
	}{
		{"omitted", baseYAML(), 1048576},
		{"empty", withLogBuffer(`""`), 1048576},
		{"lower edge", withLogBuffer(`"256KiB"`), 262144},
		{"upper edge", withLogBuffer(`"16MiB"`), 16777216},
		{"4MiB", withLogBuffer(`"4MiB"`), 4194304},
		{"1536KiB", withLogBuffer(`"1536KiB"`), 1572864},
		{"unquoted", withLogBuffer(`4MiB`), 4194304},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustLoadYAMLString(t, tc.yaml)
			if cfg.LogBuffer != tc.want {
				t.Errorf("LogBuffer = %d, want %d", cfg.LogBuffer, tc.want)
			}
		})
	}
}

func TestLoad_LogBuffer_Rejects(t *testing.T) {
	const (
		fmtMsg = `must be a whole number of KiB or MiB, got %q — remediation: write log_buffer as digits followed by KiB or MiB, e.g. "4MiB", or omit it to use 1MiB`
		rngMsg = `must be from 256KiB to 16MiB, got %q — remediation: set log_buffer between 256KiB and 16MiB, e.g. "4MiB", or omit it to use 1MiB; to cut log volume instead, set log_level: warn`
	)
	cases := []struct {
		raw   string // YAML scalar as written
		value string // the value Load sees
		msg   string
	}{
		{`1024`, "1024", fmtMsg},
		{`"1MB"`, "1MB", fmtMsg},
		{`"4mib"`, "4mib", fmtMsg},
		{`"1.5MiB"`, "1.5MiB", fmtMsg},
		{`"-1MiB"`, "-1MiB", fmtMsg},
		{`"4 MiB"`, "4 MiB", fmtMsg},
		{`"MiB"`, "MiB", fmtMsg},
		{`"true"`, "true", fmtMsg},
		{`"255KiB"`, "255KiB", rngMsg},
		{`"0KiB"`, "0KiB", rngMsg},
		{`"17MiB"`, "17MiB", rngMsg},
		{`"16385KiB"`, "16385KiB", rngMsg},
		{`"99999999999MiB"`, "99999999999MiB", rngMsg},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			_, err := loadYAMLString(t, withLogBuffer(tc.raw))
			var ve *config.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v (%T), want *ValidationError", err, err)
			}
			if ve.Field != "log_buffer" {
				t.Errorf("Field = %q, want log_buffer", ve.Field)
			}
			if want := fmt.Sprintf(tc.msg, tc.value); ve.Message != want {
				t.Errorf("Message = %q, want %q", ve.Message, want)
			}
		})
	}
}

func TestExport_LogBuffer_CanonicalAndOmittedAtDefault(t *testing.T) {
	export := func(t *testing.T, cfg config.Config) string {
		t.Helper()
		out, err := config.Export(cfg)
		if err != nil {
			t.Fatalf("Export: %v", err)
		}
		return string(out)
	}
	if s := export(t, mustLoadYAMLString(t, baseYAML())); strings.Contains(s, "log_buffer:") {
		t.Errorf("default exported a log_buffer key:\n%s", s)
	}
	if s := export(t, mustLoadYAMLString(t, withLogBuffer(`"2048KiB"`))); !strings.Contains(s, "\nlog_buffer: 2MiB\n") {
		t.Errorf("2048KiB not exported as 2MiB:\n%s", s)
	}
	if s := export(t, mustLoadYAMLString(t, withLogBuffer(`"1536KiB"`))); !strings.Contains(s, "\nlog_buffer: 1536KiB\n") {
		t.Errorf("1536KiB not exported as 1536KiB:\n%s", s)
	}
	zero := mustLoadYAMLString(t, baseYAML())
	zero.LogBuffer = 0
	if s := export(t, zero); strings.Contains(s, "log_buffer:") {
		t.Errorf("LogBuffer 0 exported a log_buffer key:\n%s", s)
	}
	// Values Load would reject or not round-trip are omitted, not written.
	for _, bad := range []int{1000, 1500, 256<<10 - 1024, 64 << 20, -1024} {
		c := mustLoadYAMLString(t, baseYAML())
		c.LogBuffer = bad
		if s := export(t, c); strings.Contains(s, "log_buffer:") {
			t.Errorf("LogBuffer %d exported a log_buffer key:\n%s", bad, s)
		}
	}
}

// precedenceDoc builds a config file from the minimum-valid fields, with any
// of listen, log_level, upstreams or timeouts replaced by the override (an
// empty override omits the field), followed by extra top-level text.
func precedenceDoc(over map[string]string, extra string) string {
	parts := []struct{ key, def string }{
		{"listen", "listen: \"127.0.0.1:5354\"\n"},
		{"log_level", "log_level: \"info\"\n"},
		{"upstreams", "upstreams:\n  - address: \"9.9.9.9:853\"\n    server_name: \"dns.quad9.net\"\n"},
		{"timeouts", "timeouts:\n  dial: \"3s\"\n  query: \"2s\"\n  shutdown: \"5s\"\n"},
	}
	var b strings.Builder
	for _, p := range parts {
		if v, ok := over[p.key]; ok {
			b.WriteString(v)
			continue
		}
		b.WriteString(p.def)
	}
	b.WriteString(extra)
	return b.String()
}

func timeoutsYAML(dial, query, shutdown string) map[string]string {
	return map[string]string{"timeouts": "timeouts:\n  dial: \"" + dial + "\"\n  query: \"" + query + "\"\n  shutdown: \"" + shutdown + "\"\n"}
}

func mergeOver(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// errorPrecedenceRows pins which error Load returns when a file has two
// faults. both has the winning fault and the second fault; second has only the
// second fault. want is "unknown" (*UnknownKeyError), "parse" (*ParseError) or
// a ValidationError field.
var errorPrecedenceRows = []struct {
	name, both, second, want, secondWant string
}{
	{
		"unknown key before bad listen", precedenceDoc(map[string]string{"listen": "listen: \"nonsense\"\n"}, "bogus: 1\n"),
		precedenceDoc(map[string]string{"listen": "listen: \"nonsense\"\n"}, ""), "unknown", "listen",
	},
	{
		"type error before null key", precedenceDoc(map[string]string{"listen": "listen: [1]\n"}, "~: 1\n"),
		precedenceDoc(nil, "~: 1\n"), "parse", "unknown",
	},
	{
		"null key before extra document", precedenceDoc(nil, "~: 1\n---\nlisten: x\n"),
		precedenceDoc(nil, "---\nlisten: x\n"), "unknown", "parse",
	},
	{
		"extra document before block_response", precedenceDoc(nil, "block_response:\n  mode: \"bogus\"\n---\nlisten: x\n"),
		precedenceDoc(nil, "block_response:\n  mode: \"bogus\"\n"), "parse", "block_response.mode",
	},
	{
		"block_response before log_buffer", precedenceDoc(nil, "block_response:\n  mode: \"bogus\"\nlog_buffer: \"bogus\"\n"),
		precedenceDoc(nil, "log_buffer: \"bogus\"\n"), "block_response.mode", "log_buffer",
	},
	{
		"log_buffer before timeouts parse", precedenceDoc(timeoutsYAML("x", "2s", "5s"), "log_buffer: \"bogus\"\n"),
		precedenceDoc(timeoutsYAML("x", "2s", "5s"), ""), "log_buffer", "timeouts.dial",
	},
	{
		"dial parse before query parse", precedenceDoc(timeoutsYAML("x", "x", "5s"), ""),
		precedenceDoc(timeoutsYAML("3s", "x", "5s"), ""), "timeouts.dial", "timeouts.query",
	},
	{
		"query parse before shutdown parse", precedenceDoc(timeoutsYAML("3s", "x", "x"), ""),
		precedenceDoc(timeoutsYAML("3s", "2s", "x"), ""), "timeouts.query", "timeouts.shutdown",
	},
	{
		"timeouts parse before validate", precedenceDoc(mergeOver(timeoutsYAML("3s", "2s", "x"), map[string]string{"listen": ""}), ""),
		precedenceDoc(map[string]string{"listen": ""}, ""), "timeouts.shutdown", "listen",
	},
	{
		"listen before log_level", precedenceDoc(map[string]string{"listen": "", "log_level": "log_level: \"loud\"\n"}, ""),
		precedenceDoc(map[string]string{"log_level": "log_level: \"loud\"\n"}, ""), "listen", "log_level",
	},
	{
		"log_level before upstreams", precedenceDoc(map[string]string{"log_level": "log_level: \"loud\"\n", "upstreams": "upstreams: []\n"}, ""),
		precedenceDoc(map[string]string{"upstreams": "upstreams: []\n"}, ""), "log_level", "upstreams",
	},
	{
		"upstreams before blocklists", precedenceDoc(map[string]string{"upstreams": "upstreams: []\n"}, "blocklists: []\n"),
		precedenceDoc(nil, "blocklists: []\n"), "upstreams", "blocklists",
	},
	{
		"upstream address before server_name",
		precedenceDoc(map[string]string{"upstreams": "upstreams:\n  - address: \"bad\"\n    server_name: \"\"\n"}, ""),
		precedenceDoc(map[string]string{"upstreams": "upstreams:\n  - address: \"9.9.9.9:853\"\n    server_name: \"\"\n"}, ""),
		"upstreams[0].address", "upstreams[0].server_name",
	},
	{
		"blocklists before allowlists", precedenceDoc(nil, "blocklists: []\nallowlists: []\n"),
		precedenceDoc(nil, "allowlists: []\n"), "blocklists", "allowlists",
	},
	{
		"allowlists before decoys", precedenceDoc(nil, "allowlists: []\ndecoys: []\n"),
		precedenceDoc(nil, "decoys: []\n"), "allowlists", "decoys",
	},
	{
		"decoys before model", precedenceDoc(nil, "decoys: []\nmodel:\n  builtin: \"lexical\"\n  command: [\"x\"]\n"),
		precedenceDoc(nil, "model:\n  builtin: \"lexical\"\n  command: [\"x\"]\n"), "decoys", "model",
	},
	{
		"model before timeouts", precedenceDoc(timeoutsYAML("0s", "2s", "5s"), "model:\n  builtin: \"lexical\"\n  command: [\"x\"]\n"),
		precedenceDoc(timeoutsYAML("0s", "2s", "5s"), ""), "model", "timeouts.dial",
	},
	{
		"dial before query when not positive", precedenceDoc(timeoutsYAML("0s", "0s", "5s"), ""),
		precedenceDoc(timeoutsYAML("3s", "0s", "5s"), ""), "timeouts.dial", "timeouts.query",
	},
	{
		"query before shutdown when not positive", precedenceDoc(timeoutsYAML("3s", "0s", "0s"), ""),
		precedenceDoc(timeoutsYAML("3s", "2s", "0s"), ""), "timeouts.query", "timeouts.shutdown",
	},
}

func assertPrecedenceWinner(t *testing.T, err error, want string) {
	t.Helper()
	var uk *config.UnknownKeyError
	var pe *config.ParseError
	switch want {
	case "unknown":
		if !errors.As(err, &uk) {
			t.Fatalf("want *UnknownKeyError, got %T: %v", err, err)
		}
	case "parse":
		if !errors.As(err, &pe) {
			t.Fatalf("want *ParseError, got %T: %v", err, err)
		}
	default:
		assertValidationField(t, err, want)
	}
}

func TestLoad_ErrorPrecedence(t *testing.T) {
	for _, row := range errorPrecedenceRows {
		t.Run(row.name, func(t *testing.T) {
			_, err := loadYAMLString(t, row.both)
			assertPrecedenceWinner(t, err, row.want)
			// The second fault alone must produce its own error, so the
			// row cannot pass vacuously.
			_, err = loadYAMLString(t, row.second)
			assertPrecedenceWinner(t, err, row.secondWant)
		})
	}
}
