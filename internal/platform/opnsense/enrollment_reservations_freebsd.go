//go:build freebsd

package opnsense

import (
	"context"

	"switchyard/internal/domain"
)

// ReadEnrollmentReservations reads the operator's disabled automation anchor
// and on-link gateways. Native preparation subsequently checks that this
// scope and all selected interfaces still match the platform configuration.
func ReadEnrollmentReservations(ctx context.Context) (EnrollmentPolicyAnchor, []domain.OPNsenseGateway, error) {
	var empty EnrollmentPolicyAnchor
	raw, err := readInventoryConfigBytes()
	if err != nil {
		return empty, nil, err
	}
	defer clear(raw)
	declarations, _, err := ParseInventoryConfig(raw)
	if err != nil {
		return empty, nil, ErrInventory
	}
	anchor, declared, err := parseEnrollmentReservations(raw, declarations)
	if err != nil {
		return empty, nil, err
	}
	var gateways []domain.OPNsenseGateway
	for _, gateway := range declared {
		target := gateway.NextHop
		if target.Is6() && target.IsLinkLocalUnicast() {
			target = target.WithZone(gateway.Device)
		}
		route, err := nativeRouteTo(ctx, target)
		if err == nil && route.direct && route.device == gateway.Device {
			gateways = append(gateways, gateway)
		}
	}
	return anchor, gateways, nil
}
