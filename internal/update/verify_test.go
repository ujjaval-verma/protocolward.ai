// SPDX-License-Identifier: Apache-2.0

package update

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// fixtureDir resolves <repo-root>/testdata/update/v0.1-<variant>.
func fixtureDir(tb testing.TB, variantName string) string {
	tb.Helper()
	return filepath.Join(fixtureRoot(tb), "v0.1-"+variantName)
}

// TestVerify_Good is the tracer bullet: exercises the entire two-layer
// trust chain end-to-end against the canonical good fixture.
func TestVerify_Good(t *testing.T) {
	got, err := Verify(fixtureDir(t, "good"), "")
	if err != nil {
		t.Fatalf("Verify(good) error: %v", err)
	}
	if got == nil {
		t.Fatal("Verify(good) returned nil VerifiedTargets without error")
	}
	if got.RootVersion != 1 {
		t.Errorf("RootVersion = %d, want 1", got.RootVersion)
	}
	if got.TargetsVersion != 1 {
		t.Errorf("TargetsVersion = %d, want 1", got.TargetsVersion)
	}
	if _, ok := got.Targets["feed.json"]; !ok {
		t.Errorf("Targets missing feed.json; got keys: %v", keys(got.Targets))
	}
	if got.Expires.IsZero() {
		t.Errorf("Expires is zero")
	}
}

// TestVerify_FailureModes — one row per public sentinel, one fixture
// per row. Closes the spec-review B2/B4 coverage gap.
func TestVerify_FailureModes(t *testing.T) {
	cases := []struct {
		variant string
		want    error
	}{
		{"missing-trust-root", ErrFixtureLayout},
		{"bad-cosign", ErrCosignBundle},
		{"bad-root-sig", ErrTUFRoot},
		{"expired", ErrTUFTargets},
		{"tampered-target", ErrTargetHash},
	}
	for _, tc := range cases {
		t.Run(tc.variant, func(t *testing.T) {
			got, err := Verify(fixtureDir(t, tc.variant), "")
			if err == nil {
				t.Fatalf("Verify(%s) returned no error; got %+v", tc.variant, got)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("Verify(%s) error = %v; want errors.Is(...%v)", tc.variant, err, tc.want)
			}
		})
	}
}

// TestVerify_TrustRootOverride verifies that passing an explicit
// trustRootPath bypasses the fixture-dir default. Cross-using the
// good fixture's trust root against the bad-cosign fixture still
// fails (the signature itself is wrong) — the override is wired but
// the chain still breaks at the cosign layer.
func TestVerify_TrustRootOverride(t *testing.T) {
	goodTrustRoot := filepath.Join(fixtureDir(t, "good"), "cosign-trust-root.pem")
	// Good fixture + explicit trust root pointing at its own file: same as default.
	if _, err := Verify(fixtureDir(t, "good"), goodTrustRoot); err != nil {
		t.Fatalf("Verify(good, explicit trustRoot) error: %v", err)
	}
	// Missing-trust-root variant + explicit override: should now succeed
	// (the missing file in the fixture dir is irrelevant when we point
	// elsewhere). This is the operator escape-hatch the spec named.
	if _, err := Verify(fixtureDir(t, "missing-trust-root"), goodTrustRoot); err != nil {
		t.Fatalf("Verify(missing-trust-root, explicit trustRoot) error: %v", err)
	}
}

// dirFault damages a fixture copy in place.
type dirFault func(tb testing.TB, dir string)

func faultRemove(rel string) dirFault {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		if err := os.RemoveAll(filepath.Join(dir, rel)); err != nil {
			tb.Fatalf("remove %s: %v", rel, err)
		}
	}
}

func faultReplaceWith(rel, content string) dirFault {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
			tb.Fatalf("write %s: %v", rel, err)
		}
	}
}

// faultDirInstead replaces a file with a directory: os.Stat still
// passes, a later os.ReadFile does not.
func faultDirInstead(rel string) dirFault {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		p := filepath.Join(dir, rel)
		if err := os.Remove(p); err != nil {
			tb.Fatalf("remove %s: %v", rel, err)
		}
		if err := os.Mkdir(p, 0o700); err != nil {
			tb.Fatalf("mkdir %s: %v", rel, err)
		}
	}
}

func faultAppendByte(rel string) dirFault {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		f, err := os.OpenFile(filepath.Join(dir, rel), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			tb.Fatalf("open %s: %v", rel, err)
		}
		if _, err := f.WriteString("\n"); err != nil {
			_ = f.Close()
			tb.Fatalf("append %s: %v", rel, err)
		}
		if err := f.Close(); err != nil {
			tb.Fatalf("close %s: %v", rel, err)
		}
	}
}

// faultEdit rewrites a file in place through edit.
func faultEdit(rel string, edit func([]byte) []byte) dirFault {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		p := filepath.Join(dir, rel)
		b, err := os.ReadFile(p)
		if err != nil {
			tb.Fatalf("read %s: %v", rel, err)
		}
		if err := os.WriteFile(p, edit(b), 0o600); err != nil {
			tb.Fatalf("write %s: %v", rel, err)
		}
	}
}

// faultedCopy copies the named fixture variant to a temp dir and applies
// the faults in order.
func faultedCopy(tb testing.TB, variant string, faults []dirFault) string {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.CopyFS(dir, os.DirFS(fixtureDir(tb, variant))); err != nil {
		tb.Fatalf("copy fixture %s: %v", variant, err)
	}
	for _, f := range faults {
		f(tb, dir)
	}
	return dir
}

// precedenceRows: each row has a winning fault and a losing fault. The
// combined fixture (base + faults) must report want; the losing fault
// alone (loserBase + loserFaults) must report loser, so no row passes
// vacuously.
var precedenceRows = []struct {
	name        string
	base        string
	faults      []dirFault
	loserBase   string
	loserFaults []dirFault
	want, loser error
}{
	{
		name:        "layout_targets_dir_over_cosign",
		base:        "good",
		faults:      []dirFault{faultRemove("targets"), faultReplaceWith("root.json.cosign-bundle", "{}")},
		loserBase:   "good",
		loserFaults: []dirFault{faultReplaceWith("root.json.cosign-bundle", "{}")},
		want:        ErrFixtureLayout, loser: ErrCosignBundle,
	},
	{
		name:        "layout_targets_json_over_cosign",
		base:        "good",
		faults:      []dirFault{faultRemove("targets.json"), faultReplaceWith("root.json.cosign-bundle", "{}")},
		loserBase:   "good",
		loserFaults: []dirFault{faultReplaceWith("root.json.cosign-bundle", "{}")},
		want:        ErrFixtureLayout, loser: ErrCosignBundle,
	},
	{
		name:      "cosign_over_tuf_root",
		base:      "bad-root-sig",
		faults:    []dirFault{faultReplaceWith("root.json.cosign-bundle", "{}")},
		loserBase: "bad-root-sig",
		want:      ErrCosignBundle, loser: ErrTUFRoot,
	},
	{
		name:        "tuf_root_over_targets_json_read",
		base:        "bad-root-sig",
		faults:      []dirFault{faultDirInstead("targets.json")},
		loserBase:   "good",
		loserFaults: []dirFault{faultDirInstead("targets.json")},
		want:        ErrTUFRoot, loser: ErrFixtureLayout,
	},
	{
		name:        "tuf_targets_over_target_file_read",
		base:        "expired",
		faults:      []dirFault{faultRemove("targets/feed.json")},
		loserBase:   "good",
		loserFaults: []dirFault{faultRemove("targets/feed.json")},
		want:        ErrTUFTargets, loser: ErrFixtureLayout,
	},
}

// TestVerify_ErrorPrecedence pins which sentinel Verify reports when two
// faults are present: layout stats, then cosign, then the TUF root, then
// targets.json (read, parse, signature, expiry), then the target files. The
// single-fault subtests pin the length, signature and sha256 checks.
func TestVerify_ErrorPrecedence(t *testing.T) {
	for _, tc := range precedenceRows {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(faultedCopy(t, tc.base, tc.faults), ""); !errors.Is(err, tc.want) {
				t.Errorf("combined faults: error = %v; want errors.Is(...%v)", err, tc.want)
			}
			if _, err := Verify(faultedCopy(t, tc.loserBase, tc.loserFaults), ""); !errors.Is(err, tc.loser) {
				t.Errorf("losing fault alone: error = %v; want errors.Is(...%v)", err, tc.loser)
			}
		})
	}
	t.Run("target_length_mismatch", func(t *testing.T) {
		_, err := Verify(faultedCopy(t, "good", []dirFault{faultAppendByte("targets/feed.json")}), "")
		if !errors.Is(err, ErrTargetHash) {
			t.Fatalf("error = %v; want errors.Is(...%v)", err, ErrTargetHash)
		}
		if !strings.Contains(err.Error(), "length=") {
			t.Errorf("error %q lacks length=", err)
		}
	})
	// Editing the signed version keeps the JSON valid but breaks the
	// signature, so the delegate check must fire, and before expiry.
	bumpVersion := faultEdit("targets.json", func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"version": 1`), []byte(`"version": 2`), 1)
	})
	for _, variant := range []string{"good", "expired"} {
		t.Run("targets_signature_"+variant, func(t *testing.T) {
			_, err := Verify(faultedCopy(t, variant, []dirFault{bumpVersion}), "")
			if !errors.Is(err, ErrTUFTargets) {
				t.Fatalf("error = %v; want errors.Is(...%v)", err, ErrTUFTargets)
			}
			if !strings.Contains(err.Error(), "delegate verify") {
				t.Errorf("error %q lacks delegate verify", err)
			}
		})
	}
	t.Run("target_hash_mismatch_same_length", func(t *testing.T) {
		flip := faultEdit("targets/feed.json", func(b []byte) []byte {
			out := bytes.Clone(b)
			out[0] ^= 1 // same length, different digest
			return out
		})
		_, err := Verify(faultedCopy(t, "good", []dirFault{flip}), "")
		if !errors.Is(err, ErrTargetHash) {
			t.Fatalf("error = %v; want errors.Is(...%v)", err, ErrTargetHash)
		}
		if !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Errorf("error %q lacks sha256 mismatch", err)
		}
	})
}

// TestCheckTargetFiles_MissingSHA256 covers the branch Verify cannot reach
// through the fixtures: a declared length that matches but no sha256 entry.
func TestCheckTargetFiles_MissingSHA256(t *testing.T) {
	dir := t.TempDir()
	body := []byte("payload")
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	files := map[string]*metadata.TargetFiles{
		"feed.json": {Length: int64(len(body)), Hashes: metadata.Hashes{"sha512": []byte("x")}},
	}
	_, err := checkTargetFiles(dir, files)
	if !errors.Is(err, ErrTargetHash) {
		t.Fatalf("error = %v; want errors.Is(...%v)", err, ErrTargetHash)
	}
	if !strings.Contains(err.Error(), "lack sha256") {
		t.Errorf("error %q lacks \"lack sha256\"", err)
	}
}

func keys[K comparable, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
