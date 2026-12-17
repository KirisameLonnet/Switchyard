package offline

import (
	"fmt"
	"strings"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow/pf"
	"switchyard/internal/takeoverbundle"
)

// pfFromBundle builds a PF snapshot from the files the OPNsense export script
// writes: pf/rules.txt (pfctl -sr), pf/tables/NAME.txt, net/netstat-route4.txt
// and net/ifconfig.txt. A table file holds the declared entry count and only the
// first lines of a large alias, so a table can be truncated; the evaluator then
// treats a miss as unproven.
func pfFromBundle(b *takeoverbundle.Bundle) (*pf.Snapshot, error) {
	rules, ok := b.Text("pf/rules.txt")
	if !ok {
		return nil, fmt.Errorf("%w: bundle role %q has no pf/rules.txt", ErrOffline, b.Role())
	}
	routes, ok := b.Text("net/netstat-route4.txt")
	if !ok {
		return nil, fmt.Errorf("%w: bundle has no net/netstat-route4.txt", ErrOffline)
	}
	ifconfig, ok := b.Text("net/ifconfig.txt")
	if !ok {
		return nil, fmt.Errorf("%w: bundle has no net/ifconfig.txt", ErrOffline)
	}
	snapshot := &pf.Snapshot{Rules: pf.ParseRules(rules), Ifaces: pf.ParseInterfaces(ifconfig),
		Tables: map[string]*pf.Table{}, TableErrors: map[string]string{}}
	var err error
	if snapshot.Routes, err = pf.ParseRoutes(routes); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOffline, err)
	}
	for _, name := range snapshot.TableNames() {
		text, ok := b.Text("pf/tables/" + name + ".txt")
		if !ok {
			snapshot.TableErrors[name] = "table " + name + " is not in the bundle"
			continue
		}
		snapshot.Tables[name] = pf.ParseTable(text)
	}
	return snapshot, nil
}

func (s *Snapshot) observePF(probe Probe, resolve EgressResolver) (domain.ShadowActualEgress, error) {
	res, err := s.PF.Observe(pf.Probe{Device: probe.Device, Source: probe.Source, Destination: probe.Destination})
	if err != nil {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %v", ErrOffline, strings.TrimPrefix(err.Error(), pf.ErrPF.Error()+": "))
	}
	egressID, ok := resolve(res.Egress)
	if !ok || egressID == "" {
		return domain.ShadowActualEgress{}, fmt.Errorf("%w: %s names no published egress", ErrOffline, res.Egress)
	}
	return domain.ShadowActualEgress{EgressID: egressID, NativeName: res.Egress, Probe: pf.ProbeLabel(res, "offline-bundle")}, nil
}
