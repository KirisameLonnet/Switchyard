//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"switchyard/internal/dnsgate"
	"switchyard/internal/domain"
)

var errDNSClassSink = errors.New("DNS class sink is not installed: class upstream sockets are not fenced")

// bindDNSClass builds the marked exchange for one class, but only after the
// native sink rule and table are read back. Without the sink, a missing class
// chain would leave the marked socket on the host default route, so the query
// is refused instead of sent.
func bindDNSClass(binding domain.DNSClassUpstreamBinding, sink *domain.DNSClassSink) (dnsgate.ExchangeFunc, error) {
	if sink == nil {
		return nil, errDNSClassSink
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rules, err := exec.CommandContext(ctx, "ip", "-j", "-4", "rule", "show").Output()
	if err != nil {
		return nil, errors.Join(errDNSClassSink, err)
	}
	routes, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "table", strconv.FormatUint(uint64(sink.Table), 10)).Output()
	if err != nil {
		return nil, errors.Join(errDNSClassSink, err)
	}
	if !dnsClassSinkInstalled(rules, routes, *sink, binding) {
		return nil, errDNSClassSink
	}
	return dnsgate.BoundExchange(binding.Mark)
}

// dnsClassSinkInstalled reads `ip -j rule show` and `ip -j route show table`.
// The sink table must hold exactly one route, default via the sink device, and
// one rule must send exactly the binding's mark to it at the declared priority.
func dnsClassSinkInstalled(ruleJSON, routeJSON []byte, sink domain.DNSClassSink, binding domain.DNSClassUpstreamBinding) bool {
	var rules []struct {
		Priority uint32 `json:"priority"`
		Mark     string `json:"fwmark"`
		Mask     string `json:"fwmask"`
		Table    string `json:"table"`
	}
	var routes []struct {
		Dst     string `json:"dst"`
		Dev     string `json:"dev"`
		Gateway string `json:"gateway"`
		Type    string `json:"type"`
	}
	if json.Unmarshal(ruleJSON, &rules) != nil || json.Unmarshal(routeJSON, &routes) != nil {
		return false
	}
	if len(routes) != 1 || routes[0].Dst != "default" || routes[0].Dev != sink.Device || routes[0].Gateway != "" ||
		routes[0].Type != "" && routes[0].Type != "unicast" {
		return false
	}
	parse := func(text string, absent uint32) (uint32, bool) {
		if text == "" {
			return absent, true
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 32)
		return uint32(v), err == nil
	}
	for _, rule := range rules {
		mark, ok1 := parse(rule.Mark, 0)
		mask, ok2 := parse(rule.Mask, 0xffffffff)
		if ok1 && ok2 && rule.Priority == sink.Priority && rule.Table == strconv.FormatUint(uint64(sink.Table), 10) &&
			rule.Mark != "" && mark == binding.Mark && mask == binding.Mask {
			return true
		}
	}
	return false
}
