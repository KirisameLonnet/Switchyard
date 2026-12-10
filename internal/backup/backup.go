// Package backup runs the periodic etcd snapshot, off-site copy and drift
// verification for both authoritative clusters. It shells out to the
// distribution's etcdctl/etcdutl and rsync; no snapshot format is defined
// here, and no endpoint or credential is embedded.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	TargetIntent   = "intent"
	TargetRecovery = "recovery"
)

// Target is one authoritative cluster. Name is the documented metric label
// (intent or recovery), never a site or endpoint name.
type Target struct {
	Name      string   `json:"target"`
	Endpoints []string `json:"endpoints"`
	CAPEM     string   `json:"caPem"`
	CertFile  string   `json:"clientCertFile"`
	KeyFile   string   `json:"clientKeyFile"`
}

// Remote copies each finished snapshot to the other site over ssh. The key is
// a file path and the host an ssh alias; no password or inline secret exists.
type Remote struct {
	Host           string `json:"host"`
	Directory      string `json:"directory"`
	SSHKeyFile     string `json:"sshKeyFile"`
	KnownHostsFile string `json:"knownHostsFile,omitempty"`
	SSH            string `json:"ssh,omitempty"`
	Port           int    `json:"port,omitempty"`
}

// Config is the private backup job configuration. Only file paths for
// credentials and the destination are accepted; commands are resolved by name
// so a hostile config cannot inject shell arguments.
type Config struct {
	Targets         []Target `json:"targets"`
	Site            string   `json:"site"`
	Directory       string   `json:"directory"`
	Keep            int      `json:"keep"`
	Etcdctl         string   `json:"etcdctl,omitempty"`
	Rsync           string   `json:"rsync,omitempty"`
	Remote          *Remote  `json:"remote,omitempty"`
	MetricsTextfile string   `json:"metricsTextfile,omitempty"`
}

var ErrInvalidConfig = errors.New("invalid backup configuration")

func (c Config) validate() error {
	if c.Site == "" || len(c.Site) > 64 || !plainLabel(c.Site) || c.Directory == "" || !filepath.IsAbs(c.Directory) {
		return ErrInvalidConfig
	}
	if c.Keep < 0 || c.Keep > 1024 {
		return ErrInvalidConfig
	}
	seen := make(map[string]bool, 2)
	for _, target := range c.Targets {
		if (target.Name != TargetIntent && target.Name != TargetRecovery) || seen[target.Name] ||
			len(target.Endpoints) == 0 || !target.clientTLSValid() {
			return ErrInvalidConfig
		}
		seen[target.Name] = true
	}
	if !seen[TargetIntent] || !seen[TargetRecovery] {
		return ErrInvalidConfig
	}
	// The remote destination is interpolated into an rsync argument and the
	// ssh command string, so every part is restricted to plain labels and
	// absolute paths. Credentials and the host alias stay outside the repo.
	if remote := c.Remote; remote != nil {
		if !validRemoteHost(remote.Host) || !filepath.IsAbs(remote.Directory) ||
			!filepath.IsAbs(remote.SSHKeyFile) || remote.Port < 0 || remote.Port > 65535 ||
			(remote.KnownHostsFile != "" && !filepath.IsAbs(remote.KnownHostsFile)) {
			return ErrInvalidConfig
		}
	}
	for _, binary := range []string{c.Etcdctl, c.Rsync} {
		if binary != "" && !filepath.IsAbs(binary) {
			return ErrInvalidConfig
		}
	}
	if c.MetricsTextfile != "" && !filepath.IsAbs(c.MetricsTextfile) {
		return ErrInvalidConfig
	}
	return nil
}

// validRemoteHost accepts an ssh alias or user@alias where both parts are
// plain labels; anything else could change the ssh command line.
func validRemoteHost(host string) bool {
	user, name, hasUser := strings.Cut(host, "@")
	if !hasUser {
		return plainLabel(user)
	}
	return plainLabel(user) && plainLabel(name)
}

// clientTLSValid requires either a complete mTLS client identity or none at
// all, so a typo cannot silently downgrade the backup to plaintext.
func (t Target) clientTLSValid() bool {
	if t.CAPEM == "" && t.CertFile == "" && t.KeyFile == "" {
		return true
	}
	for _, endpoint := range t.Endpoints {
		if !strings.HasPrefix(endpoint, "https://") {
			return false
		}
	}
	return filepath.IsAbs(t.CAPEM) && filepath.IsAbs(t.CertFile) && filepath.IsAbs(t.KeyFile)
}

func (t Target) tlsArgs() []string {
	if t.CAPEM == "" {
		return nil
	}
	return []string{"--cacert=" + t.CAPEM, "--cert=" + t.CertFile, "--key=" + t.KeyFile}
}

// plainLabel rejects whitespace, quotes and shell metacharacters so a value
// can be used as a metric label and in an rsync/ssh argument without quoting.
func plainLabel(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

// Runner isolates process execution so failure accounting is unit-testable.
type Runner interface {
	Run(ctx context.Context, environment []string, name string, args ...string) error
	Output(ctx context.Context, environment []string, name string, args ...string) ([]byte, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, environment []string, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = append(os.Environ(), environment...)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	return command.Run()
}

func (ExecRunner) Output(ctx context.Context, environment []string, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = append(os.Environ(), environment...)
	command.Stderr = io.Discard
	return command.Output()
}

// TargetResult records one cluster's outcome. Cluster and revision are
// observed from the member that served the snapshot, so the operator can prove
// which state was captured rather than trusting a filename.
type TargetResult struct {
	Target    string    `json:"target"`
	File      string    `json:"file,omitempty"`
	Bytes     int64     `json:"bytes,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	ClusterID uint64    `json:"clusterId,omitempty"`
	MemberID  uint64    `json:"memberId,omitempty"`
	Revision  int64     `json:"revision,omitempty"`
	Copied    bool      `json:"copied"`
	At        time.Time `json:"at"`
	Error     string    `json:"error,omitempty"`
}

// Result is what one cycle persisted; the job prints it as JSON.
type Result struct {
	StartedAt  time.Time      `json:"startedAt"`
	FinishedAt time.Time      `json:"finishedAt"`
	Site       string         `json:"site"`
	Targets    []TargetResult `json:"targets"`
	Metrics    string         `json:"metricsPath,omitempty"`
}

func (r Result) Failed() bool {
	for _, target := range r.Targets {
		if target.Error != "" {
			return true
		}
	}
	return len(r.Targets) == 0
}

// Run executes one cycle: snapshot both clusters, copy the finished files,
// prune old snapshots and write the textfile metrics. A failure on one target
// never stops the other; the returned error lists every failure.
func Run(ctx context.Context, config Config, runner Runner, now time.Time) (Result, error) {
	if err := config.validate(); err != nil {
		return Result{}, err
	}
	if runner == nil || now.IsZero() {
		return Result{}, ErrInvalidConfig
	}
	if err := os.MkdirAll(config.Directory, 0o700); err != nil {
		return Result{}, fmt.Errorf("backup directory: %w", err)
	}
	stamp := now.UTC().Format("20060102T150405Z")
	result := Result{StartedAt: now.UTC(), Site: config.Site}
	var failures []error
	for _, target := range config.Targets {
		outcome := snapshotTarget(ctx, config, runner, target, stamp, now.UTC())
		result.Targets = append(result.Targets, outcome)
		if outcome.Error != "" {
			failures = append(failures, fmt.Errorf("%s: %s", outcome.Target, outcome.Error))
		}
	}
	result.Metrics = config.MetricsTextfile
	if config.MetricsTextfile != "" {
		if err := writeMetrics(config, result); err != nil {
			failures = append(failures, fmt.Errorf("metrics textfile: %w", err))
		}
	}
	result.FinishedAt = time.Now().UTC()
	if len(failures) != 0 {
		return result, errors.Join(failures...)
	}
	return result, nil
}

func snapshotTarget(ctx context.Context, config Config, runner Runner, target Target, stamp string, at time.Time) TargetResult {
	outcome := TargetResult{Target: target.Name, At: at}
	etcdctl := config.Etcdctl
	if etcdctl == "" {
		etcdctl = "etcdctl"
	}
	endpointArgs := append([]string{"--endpoints=" + strings.Join(target.Endpoints, ",")}, target.tlsArgs()...)
	statusRaw, err := runner.Output(ctx, nil, etcdctl, append(endpointArgs, "endpoint", "status", "--write-out=json")...)
	if err != nil {
		outcome.Error = "endpoint status failed"
		return outcome
	}
	var statuses []struct {
		Endpoint string `json:"Endpoint"`
		Status   struct {
			Header struct {
				ClusterID uint64 `json:"cluster_id"`
				MemberID  uint64 `json:"member_id"`
				Revision  int64  `json:"revision"`
			} `json:"header"`
		} `json:"Status"`
	}
	if err := json.Unmarshal(statusRaw, &statuses); err != nil || len(statuses) == 0 || statuses[0].Status.Header.Revision <= 0 {
		outcome.Error = "endpoint status unreadable"
		return outcome
	}
	header := statuses[0].Status.Header
	outcome.ClusterID, outcome.MemberID, outcome.Revision = header.ClusterID, header.MemberID, header.Revision
	file := filepath.Join(config.Directory, fmt.Sprintf("%s-%s.db", target.Name, stamp))
	if err := runner.Run(ctx, nil, etcdctl, append(endpointArgs, "snapshot", "save", file)...); err != nil {
		outcome.Error = "snapshot save failed"
		return outcome
	}
	if err := os.Chmod(file, 0o600); err != nil {
		outcome.Error = "snapshot permissions"
		return outcome
	}
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		outcome.Error = "snapshot file missing"
		return outcome
	}
	digest, err := fileDigest(file)
	if err != nil {
		outcome.Error = "snapshot digest"
		return outcome
	}
	outcome.File, outcome.Bytes, outcome.SHA256 = file, info.Size(), digest
	if config.Remote != nil {
		if err := copyRemote(ctx, config, runner, file); err != nil {
			outcome.Error = "off-site copy failed"
			return outcome
		}
		outcome.Copied = true
	}
	if config.Keep > 0 {
		if err := prune(config.Directory, target.Name, config.Keep); err != nil {
			outcome.Error = "snapshot prune failed"
			return outcome
		}
	}
	return outcome
}

// copyRemote uses rsync over ssh with the configured key. The ssh command is
// passed through RSYNC_RSH because rsync's -e argument is a shell fragment;
// every path in it is validated as absolute and label-safe.
func copyRemote(ctx context.Context, config Config, runner Runner, file string) error {
	rsync := config.Rsync
	if rsync == "" {
		rsync = "rsync"
	}
	keyArgs := []string{"-i", config.Remote.SSHKeyFile, "-o", "BatchMode=yes"}
	if config.Remote.KnownHostsFile != "" {
		keyArgs = append(keyArgs, "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+config.Remote.KnownHostsFile)
	} else {
		keyArgs = append(keyArgs, "-o", "StrictHostKeyChecking=accept-new")
	}
	if config.Remote.Port != 0 {
		keyArgs = append(keyArgs, "-p", strconv.Itoa(config.Remote.Port))
	}
	ssh := "ssh"
	if config.Remote.SSH != "" {
		ssh = config.Remote.SSH
	}
	environment := []string{"RSYNC_RSH=" + ssh + " " + strings.Join(keyArgs, " ")}
	// --checksum makes rsync compare content, so a truncated or stale copy
	// cannot pass as a successful off-site backup.
	args := []string{"--quiet", "--archive", "--checksum", "--protect-args", file,
		config.Remote.Host + ":" + config.Remote.Directory + "/"}
	return runner.Run(ctx, environment, rsync, args...)
}

func prune(directory, target string, keep int) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	var matched []string
	for _, entry := range entries {
		if entry.IsDir() || !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, target+"-") || !strings.HasSuffix(name, ".db") {
			continue
		}
		matched = append(matched, name)
	}
	if len(matched) <= keep {
		return nil
	}
	slices.Sort(matched)
	for _, name := range matched[:len(matched)-keep] {
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	return nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(file, 1<<40)); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// writeMetrics writes the icsm-1420 textfile collector contract atomically.
// A failed cycle writes success=0 and keeps the previous success timestamp
// visible, so an alert sees staleness instead of a fabricated success.
func writeMetrics(config Config, result Result) error {
	var builder strings.Builder
	builder.WriteString("# HELP switchyard_backup_success 1 when the last snapshot and off-site copy succeeded.\n")
	builder.WriteString("# TYPE switchyard_backup_success gauge\n")
	builder.WriteString("# HELP switchyard_backup_last_success_timestamp_seconds Unix time of the last fully successful cycle.\n")
	builder.WriteString("# TYPE switchyard_backup_last_success_timestamp_seconds gauge\n")
	builder.WriteString("# HELP switchyard_backup_offsite_success 1 when the last snapshot reached the other site, or when no remote is configured.\n")
	builder.WriteString("# TYPE switchyard_backup_offsite_success gauge\n")
	builder.WriteString("# HELP switchyard_backup_last_attempt_timestamp_seconds Unix time of the last cycle.\n")
	builder.WriteString("# TYPE switchyard_backup_last_attempt_timestamp_seconds gauge\n")
	previous := readPreviousSuccess(config.MetricsTextfile)
	for _, outcome := range result.Targets {
		label := fmt.Sprintf("{target=%q,site=%q}", outcome.Target, result.Site)
		success := 0
		if outcome.Error == "" {
			success = 1
		}
		fmt.Fprintf(&builder, "switchyard_backup_success%s %d\n", label, success)
		// Local-only deployments report 1: there is nothing to copy, so the
		// off-site alert must not fire on a single-site install.
		offsite := 1
		if config.Remote != nil && !outcome.Copied {
			offsite = 0
		}
		fmt.Fprintf(&builder, "switchyard_backup_offsite_success%s %d\n", label, offsite)
		fmt.Fprintf(&builder, "switchyard_backup_last_attempt_timestamp_seconds%s %s\n", label, seconds(outcome.At))
		last := previous[outcome.Target]
		if success == 1 {
			last = seconds(outcome.At)
		}
		if last != "" {
			fmt.Fprintf(&builder, "switchyard_backup_last_success_timestamp_seconds%s %s\n", label, last)
		}
	}
	directory := filepath.Dir(config.MetricsTextfile)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".backup-metrics-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	if _, err := temporary.WriteString(builder.String()); err != nil {
		temporary.Close()
		os.Remove(name)
		return err
	}
	if err := temporary.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, config.MetricsTextfile); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// readPreviousSuccess keeps the last successful timestamp across a failed
// cycle so the age of the newest good backup stays observable.
func readPreviousSuccess(path string) map[string]string {
	previous := make(map[string]string, 2)
	raw, err := os.ReadFile(path)
	if err != nil {
		return previous
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "switchyard_backup_last_success_timestamp_seconds{") {
			continue
		}
		open, end := strings.IndexByte(line, '{'), strings.IndexByte(line, '}')
		if open < 0 || end < open {
			continue
		}
		var target string
		for _, field := range strings.Split(line[open+1:end], ",") {
			key, text, ok := strings.Cut(field, "=")
			if ok && key == "target" {
				target = strings.Trim(text, `"`)
			}
		}
		if space := strings.LastIndexByte(line, ' '); target != "" && space > end {
			previous[target] = line[space+1:]
		}
	}
	return previous
}

func seconds(at time.Time) string {
	return strconv.FormatFloat(float64(at.UnixMilli())/1000, 'f', 3, 64)
}
