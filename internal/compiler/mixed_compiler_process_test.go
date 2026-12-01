package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedCompilerFixedInputsAcrossProcesses(t *testing.T) {
	cli := os.Getenv("SWITCHYARD_COMPILER_MATRIX_CLI")
	if cli == "" {
		t.Skip("set SWITCHYARD_COMPILER_MATRIX_CLI to a built switchyard binary")
	}
	baseline := os.Getenv("SWITCHYARD_COMPILER_MATRIX_BASELINE")
	for _, row := range []struct {
		name, version string
		snapshots     []domain.Snapshot
		compatible    bool
	}{
		{"mixed-v1", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, false), true},
		{"mixed-v2-legacy", MixedRouteReleaseCompilerV2, mixedLinuxReturnSnapshots(t, true, nil), true},
		{"pf-origin-transit", MixedRouteReleaseCompilerV2, linuxTransitSnapshots(t, "table-254", true, true), true},
		{"linux-origin-transit", MixedRouteReleaseCompilerV2, linuxOriginSnapshots(t), true},
		{"pf-attachment-candidates", MixedRouteReleaseCompilerV2, mixedPFAttachmentInputs(t).snapshots(t), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			want, hash, err := CompileArtifact("tenant", row.version, row.snapshots)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			var files [][4]string
			for _, snapshot := range row.snapshots {
				name := string(snapshot.Kind)
				if snapshot.Kind == domain.SnapshotSources {
					name = "rule-sources"
				}
				path := filepath.Join(dir, name+".json")
				if err := os.WriteFile(path, snapshot.Content, 0600); err != nil {
					t.Fatal(err)
				}
				files = append(files, [4]string{"--" + name, path, "--" + name + "-version", snapshot.Version})
			}
			check := func(binary string, order [][4]string) {
				t.Helper()
				args := []string{"compile", "--tenant", "tenant", "--compiler-version", row.version}
				for _, file := range order {
					args = append(args, file[:]...)
				}
				out, err := exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("compiler process failed: %v (%s)", err, out)
				}
				if !bytes.Equal(bytes.TrimSuffix(out, []byte{'\n'}), want) {
					t.Fatalf("compiler process changed fixed input identity %s or artifact bytes", hash)
				}
				var identity struct{ PlanHash string }
				if err := json.Unmarshal(out, &identity); err != nil || identity.PlanHash != hash {
					t.Fatalf("missing PlanHash %s: %v", hash, err)
				}
			}
			for i := range files {
				order := slices.Concat(files[i:], files[:i])
				if i%2 == 1 {
					slices.Reverse(order)
				}
				check(cli, order)
			}
			if row.compatible && baseline != "" {
				check(baseline, files)
			}
			t.Logf("%d independent compile processes reproduced PlanHash %s and artifact SHA-256 %s%s",
				len(files), hash, transitFixtureDigest(want), compatibilityResult(row.compatible, baseline))
		})
	}
}

func compatibilityResult(compatible bool, baseline string) string {
	if compatible && baseline != "" {
		return fmt.Sprintf(" and exactly matched the baseline binary %q", filepath.Base(baseline))
	}
	return ""
}
