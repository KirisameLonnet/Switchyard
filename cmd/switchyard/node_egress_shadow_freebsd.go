//go:build freebsd

package main

import (
	"context"
	"errors"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow/pf"
)

type pfShadowObserver struct{ snapshot *pf.Snapshot }

// newShadowObserver reads PF and the routing table once for the whole round, so
// every class is judged against one consistent state. The read goes through
// pf.ExecRunner, which refuses every command except the fixed read-only set
// (pfctl -sr, pfctl -t NAME -T show, netstat -rn -f inet, ifconfig -a); this
// platform has no executor in the shadow process to gate.
func newShadowObserver(config nodeEgressShadowConfig) (shadowObserver, error) {
	if config.Namespace != "" {
		return nil, errors.New("namespace is not supported on FreeBSD")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	snapshot, err := pf.Collect(ctx, pf.ExecRunner)
	if err != nil {
		return nil, err
	}
	return pfShadowObserver{snapshot: snapshot}, nil
}

func (o pfShadowObserver) observe(class nodeEgressShadowClass, flow domain.ShadowFlow) (domain.ShadowActualEgress, error) {
	res, err := o.snapshot.Observe(pf.Probe{Device: class.Device, Source: flow.Source, Destination: flow.Destination})
	if err != nil {
		return domain.ShadowActualEgress{}, err
	}
	egressID, ok := publishedEgress(res.Egress)
	if !ok {
		return domain.ShadowActualEgress{}, errors.New("empty egress name")
	}
	return domain.ShadowActualEgress{EgressID: egressID, NativeName: res.Egress, Probe: pf.ProbeLabel(res, "live")}, nil
}
