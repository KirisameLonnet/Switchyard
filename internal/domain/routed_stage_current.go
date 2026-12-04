package domain

import "errors"

var ErrRouteStageNotIssued = errors.New("no current permit for this native route stage")
var ErrRouteStageWaitInUse = errors.New("the enrolled node already has a permit waiter")

type RouteStageCurrent struct {
	Permit   RouteStagePermit
	Recorded bool
}

func (s NativeStage) IsRouteStage() bool {
	switch s {
	case PrepareEgress, PrepareReturn, ProtectIngress, ActivateIngress:
		return true
	default:
		return false
	}
}
