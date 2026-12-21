//go:build freebsd

package opnsense

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	featureAvailable   = "available"
	featureUnavailable = "unavailable"
	featureUnknown     = "unknown"
)

var ErrScope = errors.New("OPNsense system or gateway name could not be identified")

type Capabilities struct {
	SystemVersion             string   `json:"systemVersion"`
	KernelVersion             string   `json:"kernelVersion"`
	FIBCount                  int      `json:"fibCount,omitempty"`
	PFEnabled                 *bool    `json:"pfEnabled,omitempty"`
	PFRulesDigest             string   `json:"pfRulesSha256,omitempty"`
	FRRVersion                string   `json:"frrVersion,omitempty"`
	FRRPluginVersion          string   `json:"frrPluginVersion,omitempty"`
	UnboundDNSTap             string   `json:"unboundDnstap"`
	DnsmasqFirewallAliasIPSet string   `json:"dnsmasqFirewallAliasIpset"`
	AutomationSearchScope     string   `json:"automationSearchScope"`
	AutomationWriteScope      string   `json:"automationWriteScope"`
	LegacyRuleCount           *int     `json:"legacyRuleCount,omitempty"`
	NonAutomationRuleCount    *int     `json:"nonAutomationRuleCount,omitempty"`
	GatewayName               string   `json:"gatewayName"`
	GatewayListed             *bool    `json:"gatewayListed,omitempty"`
	Diagnostics               []string `json:"diagnostics"`
}

// Observe reads the native, vendor-owned configuration model and the active
// PF rules independently. Only bounded, non-secret capability data is reported.
func Observe(ctx context.Context, gateway string) (Capabilities, error) {
	var result Capabilities
	if ctx == nil || !validGateway(gateway) {
		return result, ErrScope
	}
	system, err := query(ctx, "/usr/local/sbin/opnsense-version")
	if err != nil {
		return result, ErrScope
	}
	version, supported := systemVersion(system)
	if !supported {
		return result, fmt.Errorf("%w: %w", ErrScope, unsupportedOPNsensePlatform(system, ""))
	}
	result.SystemVersion = version
	result.GatewayName = gateway
	result.Diagnostics = []string{}
	result.UnboundDNSTap, result.DnsmasqFirewallAliasIPSet = featureUnknown, featureUnknown

	kernel, err := query(ctx, "/bin/freebsd-version", "-k")
	if err != nil || len(strings.Fields(kernel)) != 1 {
		result.Diagnostics = append(result.Diagnostics, "kernel-version-unknown")
	} else {
		result.KernelVersion = strings.TrimSpace(kernel)
	}
	fib, err := query(ctx, "/sbin/sysctl", "-n", "net.fibs")
	count, parseErr := strconv.Atoi(strings.TrimSpace(fib))
	if err != nil || parseErr != nil || count < 1 {
		result.Diagnostics = append(result.Diagnostics, "fib-count-unknown")
	} else {
		result.FIBCount = count
		if count == 1 {
			result.Diagnostics = append(result.Diagnostics, "single-fib")
		}
	}
	result.observePF(ctx)
	result.observeFRR(ctx)
	result.observeDNS(ctx)
	result.observeModels(ctx)
	return result, nil
}

func (c *Capabilities) observePF(ctx context.Context) {
	info, err := query(ctx, "/sbin/pfctl", "-s", "info")
	switch {
	case err == nil && strings.HasPrefix(info, "Status: Enabled"):
		enabled := true
		c.PFEnabled = &enabled
	case err == nil && strings.HasPrefix(info, "Status: Disabled"):
		enabled := false
		c.PFEnabled = &enabled
		c.Diagnostics = append(c.Diagnostics, "pf-disabled")
	default:
		c.Diagnostics = append(c.Diagnostics, "pf-status-unknown")
	}
	rules, err := query(ctx, "/sbin/pfctl", "-a", "*", "-s", "rules")
	if err != nil {
		c.Diagnostics = append(c.Diagnostics, "pf-rules-unknown")
		return
	}
	digest := sha256.Sum256([]byte(rules))
	c.PFRulesDigest = hex.EncodeToString(digest[:])
}

func (c *Capabilities) observeFRR(ctx context.Context) {
	zebra, err := query(ctx, "/usr/local/sbin/zebra", "--version")
	fields := strings.Fields(zebra)
	if err != nil || len(fields) < 3 || fields[0] != "zebra" || fields[1] != "version" {
		c.Diagnostics = append(c.Diagnostics, "frr-version-unknown")
	} else {
		c.FRRVersion = fields[2]
	}
	plugin, err := query(ctx, "/usr/local/sbin/pkg-static", "query", "%v", "os-frr")
	if err != nil || len(strings.Fields(plugin)) != 1 {
		c.Diagnostics = append(c.Diagnostics, "frr-plugin-unknown")
	} else {
		c.FRRPluginVersion = strings.TrimSpace(plugin)
	}
}

func (c *Capabilities) observeDNS(ctx context.Context) {
	unbound, err := query(ctx, "/usr/local/sbin/unbound", "-V")
	if err == nil {
		c.UnboundDNSTap = tokenCapability(unbound, "Configure line:", "--enable-dnstap", "--disable-dnstap")
	}
	if c.UnboundDNSTap != featureAvailable {
		c.Diagnostics = append(c.Diagnostics, "unbound-dnstap-"+c.UnboundDNSTap)
	}
	dnsmasq, err := query(ctx, "/usr/local/sbin/dnsmasq", "--version")
	if err == nil {
		c.DnsmasqFirewallAliasIPSet = tokenCapability(dnsmasq, "Compile time options:", "ipset", "no-ipset")
		if c.DnsmasqFirewallAliasIPSet == featureAvailable {
			c.DnsmasqFirewallAliasIPSet = dnsmasqAliasModel()
		}
	}
	if c.DnsmasqFirewallAliasIPSet != featureAvailable {
		c.Diagnostics = append(c.Diagnostics, "dnsmasq-firewall-alias-ipset-"+c.DnsmasqFirewallAliasIPSet)
	}
}

func (c *Capabilities) observeModels(ctx context.Context) {
	c.AutomationSearchScope, c.AutomationWriteScope = featureUnknown, featureUnknown
	if supportedOPNsenseVersion(c.SystemVersion) {
		c.AutomationSearchScope = "mixed-rule-catalog"
		c.AutomationWriteScope = "automation-model"
		c.Diagnostics = append(c.Diagnostics, "automation-legacy-readonly")
	} else {
		c.Diagnostics = append(c.Diagnostics, "automation-rule-scope-unknown")
	}
	legacy, err := query(ctx, "/usr/local/sbin/configctl", "filter", "list", "legacy_rules")
	if err == nil {
		c.LegacyRuleCount = ruleCount(legacy)
	}
	if c.LegacyRuleCount == nil {
		c.Diagnostics = append(c.Diagnostics, "legacy-rules-unknown")
	}
	native, err := query(ctx, "/usr/local/sbin/configctl", "filter", "list", "non_mvc_rules")
	if err == nil {
		c.NonAutomationRuleCount = ruleCount(native)
	}
	if c.NonAutomationRuleCount == nil {
		c.Diagnostics = append(c.Diagnostics, "non-automation-rules-unknown")
	}
	gateways, err := query(ctx, "/usr/local/sbin/configctl", "interface", "gateways", "list")
	if err == nil {
		c.GatewayListed = containsGateway(gateways, c.GatewayName)
	}
	switch {
	case c.GatewayListed == nil:
		c.Diagnostics = append(c.Diagnostics, "gateway-inventory-unknown")
	case !*c.GatewayListed:
		c.Diagnostics = append(c.Diagnostics, "gateway-not-found")
	}
}

func systemVersion(raw string) (string, bool) {
	fields := strings.Fields(raw)
	if len(fields) != 3 || fields[0] != "OPNsense" || !strings.HasPrefix(fields[1], "26.1.") || fields[2] != "(amd64)" {
		return "", false
	}
	return fields[1], true
}

func tokenCapability(output, prefix, positive, negative string) string {
	var enabled, disabled bool
	for line := range strings.SplitSeq(output, "\n") {
		fields, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		for _, flag := range strings.Fields(fields) {
			switch flag {
			case positive:
				enabled = true
			case negative:
				disabled = true
			}
		}
	}
	if enabled != disabled {
		if enabled {
			return featureAvailable
		}
		return featureUnavailable
	}
	return featureUnknown
}

func dnsmasqAliasModel() string {
	const model = "/usr/local/opnsense/mvc/app/models/OPNsense/Dnsmasq/Dnsmasq.xml"
	info, err := os.Stat(model)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
		return featureUnknown
	}
	raw, err := os.ReadFile(model)
	if err != nil {
		return featureUnknown
	}
	if bytes.Contains(raw, []byte("<ipset type=\"ModelRelationField\">")) &&
		bytes.Contains(raw, []byte("<source>OPNsense.Firewall.Alias</source>")) {
		return featureAvailable
	}
	return featureUnavailable
}

func ruleCount(output string) *int {
	var list []map[string]json.RawMessage
	if json.Unmarshal([]byte(output), &list) != nil || list == nil {
		return nil
	}
	for _, row := range list {
		if len(row) == 0 {
			return nil
		}
	}
	count := len(list)
	return &count
}

func containsGateway(output, name string) *bool {
	present := false
	if strings.TrimSpace(output) == "[]" {
		return &present
	}
	var list map[string]string
	if json.Unmarshal([]byte(output), &list) != nil || list == nil {
		return nil
	}
	_, present = list[name]
	return &present
}

type commandOutput struct{ buffer bytes.Buffer }

func (b *commandOutput) Write(data []byte) (int, error) {
	if len(data) > 4<<20-b.buffer.Len() {
		return 0, errors.New("native response exceeds observation limit")
	}
	return b.buffer.Write(data)
}

func query(ctx context.Context, path string, args ...string) (string, error) {
	return queryInput(ctx, nil, path, args...)
}

func queryInput(ctx context.Context, input io.Reader, path string, args ...string) (string, error) {
	return queryCommand(ctx, input, nil, path, args...)
}

type commandPrefix []byte

func (p *commandPrefix) Write(data []byte) (int, error) {
	*p = append(*p, data[:min(1024-len(*p), len(data))]...)
	return len(data), nil
}

func queryCommand(ctx context.Context, input io.Reader, stderr io.Writer, path string, args ...string) (string, error) {
	return queryCommandTimeout(ctx, 3*time.Second, input, stderr, path, args...)
}

func queryCommandTimeout(ctx context.Context, timeout time.Duration, input io.Reader, stderr io.Writer, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, path, args...)
	command.Dir = "/"
	command.Stdin = input
	command.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"}
	var output commandOutput
	command.Stdout = &output
	command.Stderr = stderr
	// Unbound sends its version metadata to stderr.
	if path == "/usr/local/sbin/unbound" {
		command.Stderr = &output
	}
	if err := command.Run(); err != nil {
		return "", errors.Join(err, ctx.Err())
	}
	return output.buffer.String(), nil
}
