//go:build !linux && !freebsd

package main

import "errors"

func newShadowObserver(_ nodeEgressShadowConfig) (shadowObserver, error) {
	return nil, errors.New("node-egress-shadow requires Linux or FreeBSD")
}
