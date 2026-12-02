package opnsense

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/compiler"
)

const dnsmasqPFTrustAnchors = "/usr/local/share/dnsmasq/trust-anchors.conf"

type dnsmasqPFSetting struct{ key, value string }

func dnsmasqPFSettings(raw []byte) []dnsmasqPFSetting {
	var result []dnsmasqPFSetting
	for _, line := range bytes.Split(raw, []byte("\n")) {
		text := strings.TrimSpace(string(line))
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		// Dnsmasq accepts comments introduced by whitespace and '#'. The
		// '/#/' wildcard in an ipset directive is part of the value.
		if comment := strings.Index(text, " #"); comment >= 0 {
			text = strings.TrimSpace(text[:comment])
		}
		key, value, _ := strings.Cut(text, "=")
		result = append(result, dnsmasqPFSetting{strings.TrimSpace(key), strings.TrimSpace(value)})
	}
	return result
}

func validateDnsmasqPFConfig(plan DnsmasqPFPlan, files map[string][]byte) error {
	if len(plan.fragment) == 0 || len(files[dnsmasqPFConfig]) == 0 {
		return ErrDnsmasqPF
	}
	var interfaceCount, includes, portCount int
	loopbackExcluded := false
	for path, content := range files {
		if path == plan.IncludePath() {
			header, _, _ := bytes.Cut(plan.fragment, []byte("\n"))
			if !bytes.HasPrefix(content, append(bytes.Clone(header), '\n')) {
				return fmt.Errorf("%w: existing include has no scoped owner", ErrDnsmasqPF)
			}
			for _, item := range dnsmasqPFSettings(content) {
				body, prefixed := strings.CutPrefix(item.value, "/")
				_, aliases, hasSelector := strings.Cut(body, "/")
				if item.key != "ipset" || !prefixed || !hasSelector || !validDnsmasqPFAliasList(aliases) {
					return fmt.Errorf("%w: existing managed include has foreign directives", ErrDnsmasqPF)
				}
			}
			continue
		}
		for _, item := range dnsmasqPFSettings(content) {
			switch item.key {
			case "conf-dir":
				if path != dnsmasqPFConfig || item.value != strings.TrimSuffix(dnsmasqPFIncludes, "/")+",*.conf" {
					return fmt.Errorf("%w: additional resolver include directory", ErrDnsmasqPF)
				}
				includes++
			case "conf-file":
				if path != dnsmasqPFConfig || item.value != dnsmasqPFTrustAnchors || len(files[dnsmasqPFTrustAnchors]) == 0 {
					return fmt.Errorf("%w: additional resolver include file", ErrDnsmasqPF)
				}
			case "conf-script", "listen-address", "auth-server", "interface-name", "except-dns-interface":
				return fmt.Errorf("%w: additional resolver scope directive", ErrDnsmasqPF)
			case "port":
				port, err := strconv.ParseUint(item.value, 10, 16)
				if err != nil || port == 0 {
					return fmt.Errorf("%w: configured resolver DNS is disabled", ErrDnsmasqPF)
				}
				portCount++
			case "interface":
				if item.value != plan.binding.IngressDevice {
					return fmt.Errorf("%w: resolver is shared outside this ingress", ErrDnsmasqPF)
				}
				interfaceCount++
			case "except-interface":
				for part := range strings.SplitSeq(item.value, ",") {
					if !validGateway(part) || part == plan.binding.IngressDevice {
						return fmt.Errorf("%w: resolver ingress exclusion differs", ErrDnsmasqPF)
					}
					loopbackExcluded = loopbackExcluded || part == "lo0"
				}
			case "ipset":
				if err := rejectDnsmasqPFOverlap(plan, item.value); err != nil {
					return err
				}
			}
		}
	}
	if interfaceCount != 1 || includes != 1 || portCount > 1 || !loopbackExcluded {
		return fmt.Errorf("%w: an existing ingress-only resolver and managed include directory are required", ErrDnsmasqPF)
	}
	return nil
}

func rejectDnsmasqPFOverlap(plan DnsmasqPFPlan, value string) error {
	if len(plan.aliases) == 0 {
		return nil
	}
	parts := strings.Split(value, "/")
	if len(parts) < 3 || parts[0] != "" || parts[len(parts)-1] == "" || strings.ContainsAny(value, "\"'\\\t ") {
		return fmt.Errorf("%w: unknown unowned ipset syntax", ErrDnsmasqPF)
	}
	for alias := range strings.SplitSeq(parts[len(parts)-1], ",") {
		if alias == "" || slices.ContainsFunc(plan.aliases, func(a DnsmasqPFAlias) bool { return a.Name == alias }) {
			return fmt.Errorf("%w: unowned ipset uses a selected alias", ErrDnsmasqPF)
		}
	}
	for _, domain := range parts[1 : len(parts)-1] {
		name, err := compiler.NormalizeDNSName(strings.TrimLeft(domain, "."))
		if err != nil {
			return fmt.Errorf("%w: wildcard or unknown unowned ipset matches", ErrDnsmasqPF)
		}
		for _, target := range plan.boundaries {
			if name == target || strings.HasSuffix(name, "."+target) || strings.HasSuffix(target, "."+name) {
				return fmt.Errorf("%w: unowned ipset domain overlaps requested scope", ErrDnsmasqPF)
			}
		}
	}
	return nil
}

func validDnsmasqPFAliasList(list string) bool {
	for alias := range strings.SplitSeq(list, ",") {
		id, ok := strings.CutPrefix(alias, "sy_dns_")
		if !ok || len(id) != 24 || strings.IndexFunc(id, func(r rune) bool {
			return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f')
		}) != -1 {
			return false
		}
	}
	return true
}

type dnsmasqPFAliasRead struct {
	allowMissing []string
	exclude      []string
}

type dnsmasqPFAliasSnapshot struct {
	missing []string
	digest  string
}

func inspectDnsmasqPFAliases(plan DnsmasqPFPlan, xmlConfig, cron []byte, tables string, mode dnsmasqPFAliasRead) (dnsmasqPFAliasSnapshot, error) {
	var empty dnsmasqPFAliasSnapshot
	var configured struct {
		XMLName xml.Name `xml:"opnsense"`
		Entries []struct {
			UUID        string `xml:"uuid,attr"`
			Name        string `xml:"name"`
			Type        string `xml:"type"`
			Enabled     string `xml:"enabled"`
			Expire      string `xml:"expire"`
			Content     string `xml:"content"`
			Description string `xml:"description"`
			Raw         string `xml:",innerxml"`
		} `xml:"OPNsense>Firewall>Alias>aliases>alias"`
	}
	if xml.Unmarshal(xmlConfig, &configured) != nil {
		return empty, ErrDnsmasqPF
	}
	nativeTables := map[string][]string{}
	for line := range strings.SplitSeq(tables, "\n") {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 {
			nativeTables[fields[1]] = append(nativeTables[fields[1]], fields[0])
		}
	}
	var missing []string
	for _, alias := range plan.aliases {
		matches := 0
		for _, config := range configured.Entries {
			if config.Name != alias.Name {
				continue
			}
			if config.Enabled != "1" || config.Type != "external" || config.Content != "" || config.Description != alias.Description ||
				config.Expire != strconv.FormatInt(int64(alias.IdleTimeout/time.Second), 10) {
				return empty, fmt.Errorf("%w: external alias ownership or idle expiry differs", ErrDnsmasqPF)
			}
			if slices.Contains(mode.exclude, alias.Name) && config.UUID != dnsmasqPFProvisionedUUID(alias) {
				return empty, fmt.Errorf("%w: provisioned alias identity changed", ErrDnsmasqPF)
			}
			matches++
		}
		flags := nativeTables[alias.Name]
		if matches == 0 && len(flags) == 0 && slices.Contains(mode.allowMissing, alias.Name) && !bytes.Contains(cron, []byte(alias.Name)) {
			missing = append(missing, alias.Name)
			continue
		}
		if matches != 1 || len(flags) != 1 || !strings.ContainsRune(flags[0], 'a') || !strings.ContainsRune(flags[0], 'p') ||
			strings.ContainsRune(flags[0], 'c') || !hasDnsmasqPFIdleCron(cron, alias) {
			return empty, fmt.Errorf("%w: active owned External alias and its idle pruning are required", ErrDnsmasqPF)
		}
	}
	slices.Sort(missing)
	type aliasDeclaration struct{ UUID, Raw string }
	var declarations []aliasDeclaration
	for _, row := range configured.Entries {
		if !slices.Contains(mode.exclude, row.Name) {
			declarations = append(declarations, aliasDeclaration{row.UUID, row.Raw})
		}
	}
	raw, _ := json.Marshal(declarations)
	return dnsmasqPFAliasSnapshot{missing: missing, digest: dnsmasqPFDigest(raw)}, nil
}

func dnsmasqPFProvisionedUUID(alias DnsmasqPFAlias) string {
	identity := strings.TrimPrefix(alias.Description, "switchyard:dns-alias:v1:")
	digest := dnsmasqPFDigest([]byte("switchyard:dns-alias-uuid:v1:" + identity))
	return digest[:8] + "-" + digest[8:12] + "-5" + digest[13:16] + "-a" + digest[17:20] + "-" + digest[20:32]
}

func hasDnsmasqPFIdleCron(raw []byte, alias DnsmasqPFAlias) bool {
	minute := "*"
	if alias.IdleTimeout >= time.Hour {
		minute = "0,15,30,45"
	}
	seconds := strconv.FormatInt(int64(alias.IdleTimeout/time.Second), 10)
	schedule := []string{minute, "*", "*", "*", "*"}
	expected := append(slices.Clone(schedule), "/sbin/pfctl", "-t", alias.Name, "-T", "expire", seconds)
	vendor := append(slices.Clone(schedule), "(/sbin/pfctl", "-qt", "'"+alias.Name+"'", "-T", "expire", "'"+seconds+"')", ">", "/dev/null")
	for _, line := range bytes.Split(raw, []byte("\n")) {
		fields := strings.Fields(string(line))
		if slices.Equal(fields, vendor) {
			return true
		}
		for i := range fields {
			fields[i] = strings.Trim(fields[i], "'\"")
		}
		if slices.Equal(fields, expected) {
			return true
		}
	}
	return false
}

func dnsmasqPFAliasesDetached(plan DnsmasqPFPlan, tables string, requireEmpty bool) bool {
	for _, alias := range plan.aliases {
		found, addresses, refs := false, false, false
		for line := range strings.SplitSeq(tables, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if line[0] != ' ' && line[0] != '\t' {
				if found {
					break
				}
				found = len(fields) == 2 && fields[1] == alias.Name
				continue
			}
			if !found {
				continue
			}
			if fields[0] == "Addresses:" {
				addresses = len(fields) == 2 && fields[1] == "0"
			}
			if fields[0] == "References:" {
				refs = slices.Equal(fields, []string{"References:", "[", "Anchors:", "0", "Rules:", "0", "]"})
			}
		}
		if !found || !refs || requireEmpty && !addresses {
			return false
		}
	}
	return len(plan.aliases) != 0
}
