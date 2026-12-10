package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	status    string
	snapshots []string
	runs      []string
	outputs   [][]string
	failOn    string
}

func (f *fakeRunner) Run(_ context.Context, _ []string, name string, args ...string) error {
	call := name + " " + strings.Join(args, " ")
	f.runs = append(f.runs, call)
	if f.failOn != "" && strings.Contains(call, f.failOn) {
		return errors.New("injected failure")
	}
	if name == "rsync" {
		return nil
	}
	// Emulate etcdctl snapshot save by writing the requested path.
	for i, arg := range args {
		if arg == "save" && i+1 < len(args) {
			f.snapshots = append(f.snapshots, args[i+1])
			return os.WriteFile(args[i+1], []byte("snapshot"), 0o644)
		}
	}
	return nil
}

func (f *fakeRunner) Output(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.outputs = append(f.outputs, append([]string{name}, args...))
	return []byte(f.status), nil
}

func statusJSON(cluster, member uint64, revision int64) string {
	return `[{"Endpoint":"https://127.0.0.1:2379","Status":{"header":{"cluster_id":` +
		jsonNumber(cluster) + `,"member_id":` + jsonNumber(member) + `,"revision":` + jsonNumber(uint64(revision)) + `}}}]`
}

func jsonNumber(value uint64) string { return strconv.FormatUint(value, 10) }

func stamp(year int, month time.Month, day, hour int) string {
	at := time.Date(year, month, day, hour, 0, 0, 0, time.UTC)
	return strconv.FormatFloat(float64(at.UnixMilli())/1000, 'f', 3, 64)
}

func testConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		Site:      "company",
		Directory: t.TempDir(),
		Keep:      2,
		Targets: []Target{
			{Name: TargetIntent, Endpoints: []string{"https://127.0.0.1:2379"},
				CAPEM: "/pki/ca.pem", CertFile: "/pki/intent.pem", KeyFile: "/pki/intent.key"},
			{Name: TargetRecovery, Endpoints: []string{"https://127.0.0.1:2479"},
				CAPEM: "/pki/ca.pem", CertFile: "/pki/recovery.pem", KeyFile: "/pki/recovery.key"},
		},
	}
}

func TestRunSnapshotsBothClustersAndCopiesOffSite(t *testing.T) {
	config := testConfig(t)
	config.Remote = &Remote{Host: "dorm-backup", Directory: "/srv/backup", SSHKeyFile: "/keys/backup"}
	config.MetricsTextfile = filepath.Join(t.TempDir(), "switchyard-backup.prom")
	runner := &fakeRunner{status: statusJSON(11, 22, 512)}
	result, err := Run(t.Context(), config, runner, time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Targets) != 2 || result.Failed() {
		t.Fatalf("both clusters were not snapshotted: %+v", result)
	}
	for _, target := range result.Targets {
		if !target.Copied || target.Error != "" || target.SHA256 == "" || target.Bytes != int64(len("snapshot")) ||
			target.ClusterID != 11 || target.MemberID != 22 || target.Revision != 512 {
			t.Fatalf("target %+v missing observed status or copy", target)
		}
		info, err := os.Stat(target.File)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot %s must be private: %v %v", target.File, info.Mode().Perm(), err)
		}
	}
	var rsyncCalls []string
	for _, call := range runner.runs {
		if strings.HasPrefix(call, "rsync ") {
			rsyncCalls = append(rsyncCalls, call)
		}
	}
	if len(rsyncCalls) != 2 {
		t.Fatalf("off-site copy did not run for both clusters: %v", rsyncCalls)
	}
	metrics, err := os.ReadFile(config.MetricsTextfile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(metrics)
	for _, want := range []string{
		`switchyard_backup_success{target="intent",site="company"} 1`,
		`switchyard_backup_success{target="recovery",site="company"} 1`,
		`switchyard_backup_offsite_success{target="recovery",site="company"} 1`,
		`switchyard_backup_last_attempt_timestamp_seconds{target="intent",site="company"} ` + stamp(2026, 12, 10, 20),
		`switchyard_backup_last_success_timestamp_seconds{target="recovery",site="company"} ` + stamp(2026, 12, 10, 20),
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
}

func TestRunRecordsFailureAndKeepsPreviousSuccess(t *testing.T) {
	config := testConfig(t)
	config.MetricsTextfile = filepath.Join(t.TempDir(), "switchyard-backup.prom")
	first := &fakeRunner{status: statusJSON(1, 2, 10)}
	if _, err := Run(t.Context(), config, first, time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	failing := &fakeRunner{status: statusJSON(1, 2, 11), failOn: "recovery-"}
	result, err := Run(t.Context(), config, failing, time.Date(2026, 12, 10, 21, 0, 0, 0, time.UTC))
	if err == nil || !result.Failed() {
		t.Fatalf("failed recovery snapshot was reported as success: %+v", result)
	}
	metrics, err := os.ReadFile(config.MetricsTextfile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(metrics)
	if !strings.Contains(text, `switchyard_backup_success{target="recovery",site="company"} 0`) {
		t.Fatalf("failure not exported:\n%s", text)
	}
	// No remote is configured, so the off-site gauge stays healthy.
	if !strings.Contains(text, `switchyard_backup_offsite_success{target="recovery",site="company"} 1`) {
		t.Fatalf("off-site gauge misleading without a remote:\n%s", text)
	}
	// The timestamp of the last good backup stays visible for staleness alerts.
	if !strings.Contains(text, `switchyard_backup_last_success_timestamp_seconds{target="recovery",site="company"} `+stamp(2026, 12, 10, 20)) {
		t.Fatalf("previous success timestamp was lost:\n%s", text)
	}
	if !strings.Contains(text, `switchyard_backup_last_success_timestamp_seconds{target="intent",site="company"} `+stamp(2026, 12, 10, 21)) {
		t.Fatalf("successful target did not advance:\n%s", text)
	}
}

func TestRunReportsFailedOffsiteCopySeparately(t *testing.T) {
	config := testConfig(t)
	config.Remote = &Remote{Host: "dorm-backup", Directory: "/srv/backup", SSHKeyFile: "/keys/backup"}
	config.MetricsTextfile = filepath.Join(t.TempDir(), "switchyard-backup.prom")
	runner := &fakeRunner{status: statusJSON(1, 2, 3), failOn: "rsync --quiet"}
	result, err := Run(t.Context(), config, runner, time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC))
	if err == nil || !result.Failed() {
		t.Fatalf("failed off-site copy was reported as success: %+v", result)
	}
	for _, target := range result.Targets {
		if target.Copied || target.SHA256 == "" {
			t.Fatalf("target %+v must keep the local snapshot and flag the missing copy", target)
		}
	}
	metrics, err := os.ReadFile(config.MetricsTextfile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(metrics)
	for _, want := range []string{
		`switchyard_backup_success{target="intent",site="company"} 0`,
		`switchyard_backup_offsite_success{target="intent",site="company"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
	// The local snapshot still exists, so the operator can restore it.
	for _, target := range result.Targets {
		if _, err := os.Stat(target.File); err != nil {
			t.Fatalf("local snapshot was lost on copy failure: %v", err)
		}
	}
}

func TestRunPrunesToKeepCount(t *testing.T) {
	config := testConfig(t)
	config.Keep = 1
	for day := 1; day <= 3; day++ {
		if _, err := Run(t.Context(), config, &fakeRunner{status: statusJSON(1, 2, int64(day))},
			time.Date(2026, 12, day, 20, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(config.Directory)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, entry := range entries {
		for _, target := range []string{TargetIntent, TargetRecovery} {
			if strings.HasPrefix(entry.Name(), target+"-") {
				counts[target]++
			}
		}
	}
	if counts[TargetIntent] != 1 || counts[TargetRecovery] != 1 {
		t.Fatalf("prune kept %v snapshots", counts)
	}
}

func TestRunRejectsUnsafeConfiguration(t *testing.T) {
	base := testConfig(t)
	cases := map[string]func(*Config){
		"site injection":     func(c *Config) { c.Site = "company; rm -rf /" },
		"relative directory": func(c *Config) { c.Directory = "backup" },
		"missing recovery":   func(c *Config) { c.Targets = c.Targets[:1] },
		"duplicate target":   func(c *Config) { c.Targets = append(c.Targets, c.Targets[0]) },
		"relative etcdctl":   func(c *Config) { c.Etcdctl = "./etcdctl" },
		"negative keep":      func(c *Config) { c.Keep = -1 },
		"remote without key": func(c *Config) { c.Remote = &Remote{Host: "dorm", Directory: "/srv"} },
		"remote host injection": func(c *Config) {
			c.Remote = &Remote{Host: "dorm --delete", Directory: "/srv", SSHKeyFile: "/keys/k"}
		},
	}
	for name, mutate := range cases {
		config := base
		mutate(&config)
		if _, err := Run(t.Context(), config, &fakeRunner{status: statusJSON(1, 2, 3)}, time.Now()); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s was accepted: %v", name, err)
		}
	}
}

func TestRunWithoutDestinationStillSnapshots(t *testing.T) {
	config := testConfig(t)
	result, err := Run(t.Context(), config, &fakeRunner{status: statusJSON(7, 8, 9)}, time.Now())
	if err != nil || result.Failed() {
		t.Fatalf("local-only cycle failed: %v %+v", err, result)
	}
	for _, target := range result.Targets {
		if target.Copied {
			t.Fatalf("target %s claimed an off-site copy without a remote", target.Target)
		}
	}
}
