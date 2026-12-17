//go:build linux

package main

import (
	"context"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/egressshadow"
	"switchyard/internal/platform/shadowmode"
)

type linuxShadowObserver struct{ namespace string }

// newShadowObserver sets the process write gate to shadow before anything is
// read, so no executor in this process can write native state while the report
// describes it as observed.
func newShadowObserver(config nodeEgressShadowConfig) (shadowObserver, error) {
	// The mode is set first: a failure after this point still leaves the process
	// unable to write, which is the safe direction.
	if err := shadowmode.Set(domain.ShadowModeShadow); err != nil {
		return nil, err
	}
	return linuxShadowObserver{namespace: config.Namespace}, nil
}

func (o linuxShadowObserver) observe(class nodeEgressShadowClass, flow domain.ShadowFlow) (domain.ShadowActualEgress, error) {
	probe := egressshadow.Probe{Device: class.Device, Source: flow.Source,
		Destination: flow.Destination, Table: class.Table}
	if o.namespace != "" {
		return egressshadow.ObserveProbeInNamespace(o.namespace, probe, publishedEgress)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return egressshadow.ObserveProbe(ctx, probe, publishedEgress)
}
