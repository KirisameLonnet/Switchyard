package grantadmin

import (
	"errors"

	"switchyard/internal/domain"
)

// MaxRecoveryTenants bounds a single independently stored grant manifest.
const MaxRecoveryTenants = 256

var ErrRecoveryGrants = errors.New("restored tenant authorization is incomplete or inconsistent")

// RecoveredTenant contains the current PostgreSQL state and the latest
// completed grant operation observed in the same snapshot.
type RecoveredTenant struct {
	TenantID   string
	Epoch      string
	Generation uint64
	Snapshot   domain.AuthSnapshot
	Last       Prepared
}

// RecoveryBinding maps a verified tenant fence to its next generation.
type RecoveryBinding struct {
	PreviousFence  domain.AuthFence `json:"previousFence"`
	NextGeneration uint64           `json:"nextGeneration"`
}
