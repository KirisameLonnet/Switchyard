package opnsense

import (
	"encoding/xml"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrPolicy = errors.New("OPNsense policy group changed or native installation could not be verified")

// policyActiveRowIDs is the subset of owned rows PF actually loads. A
// preinstalled but unselected candidate stays in the vendor model and never
// appears in the rendered ruleset, so it must not be required in the live
// ruleset either.
func policyActiveRowIDs(programs ...domain.OPNsensePolicyProgram) map[string]bool {
	owned := map[string]bool{}
	for _, program := range programs {
		for _, rule := range program.Rules {
			if rule.Disabled {
				continue
			}
			owned[rule.UUID] = true
		}
	}
	return owned
}

func policyRowIDs(programs ...domain.OPNsensePolicyProgram) map[string]bool {
	owned := map[string]bool{}
	for _, program := range programs {
		for _, row := range compiler.OPNsensePolicyRows(program) {
			owned[row["uuid"]] = true
		}
	}
	return owned
}

func policyUnmanagedText(raw string, program, protection domain.OPNsensePolicyProgram, original []string) (string, error) {
	owned := policyRowIDs(program, protection)
	for _, text := range original {
		var row struct {
			UUID string `xml:"uuid,attr"`
		}
		if xml.Unmarshal([]byte(text), &row) != nil || row.UUID == "" {
			return "", ErrPolicy
		}
		owned[row.UUID] = true
	}
	var out strings.Builder
	for line := range strings.SplitSeq(raw, "\n") {
		skip := false
		for id := range owned {
			if strings.Contains(line, `label "`+id+`"`) {
				skip = true
				break
			}
		}
		if !skip {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return out.String(), nil
}

var policyAutomaticTable = regexp.MustCompile(`<(__automatic_[a-f0-9]+_[0-9]+)>`)

// PF gives optimizer-created constant tables a new generated name on reload.
// Compare their actual address membership, preserving the exact rule order and
// every other field. Unknown or unreadable tables remain a hard failure.
func policyUnmanagedFingerprintWithTables(raw string, program, protection domain.OPNsensePolicyProgram, original []string, readTable func(string) (string, error)) (string, error) {
	text, err := policyUnmanagedText(raw, program, protection, original)
	if err != nil {
		return "", err
	}
	return policyRulesFingerprintWithTables(text, readTable)
}

func policyRulesFingerprintWithTables(text string, readTable func(string) (string, error)) (string, error) {
	for _, match := range policyAutomaticTable.FindAllStringSubmatch(text, -1) {
		members, err := readTable(match[1])
		if err != nil {
			return "", ErrPolicy
		}
		addresses := []string{}
		for _, item := range strings.Fields(members) {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				a, e := netip.ParseAddr(item)
				if e != nil || a.Is4In6() || a.Zone() != "" {
					return "", ErrPolicy
				}
				prefix = netip.PrefixFrom(a, a.BitLen())
			}
			addresses = append(addresses, prefix.Masked().String())
		}
		if len(addresses) == 0 {
			return "", ErrPolicy
		}
		slices.Sort(addresses)
		identity := "<automatic:" + hashObservation(strings.Join(slices.Compact(addresses), "\n")) + ">"
		text = strings.ReplaceAll(text, match[0], identity)
	}
	return hashObservation(text), nil
}
