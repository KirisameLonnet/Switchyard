package domain

// IdentityDataset identifies a logical, read-consistent security data set.
// The logical digest does not depend on the physical cluster or database name.
type IdentityDataset struct {
	ClusterID    string `json:"clusterId"`
	Database     string `json:"database"`
	Schema       string `json:"schema"`
	MajorVersion int    `json:"majorVersion"`
	Tables       int    `json:"tables"`
	Sequences    int    `json:"sequences"`
	Rows         int64  `json:"rows"`
	Digest       string `json:"digest"`
}

type IdentitySnapshot struct {
	PrincipalBinding string          `json:"principalBinding"`
	Product          IdentityDataset `json:"product"`
	Kratos           IdentityDataset `json:"kratos"`
}

type IdentityDatabase struct {
	ClusterID string `json:"clusterId"`
	Database  string `json:"database"`
	Schema    string `json:"schema"`
}

// IdentityOrigin is provisioned in the independently issued writer head.
// It identifies the live databases before an operator attempts a restore.
type IdentityOrigin struct {
	PrincipalBinding string           `json:"principalBinding"`
	Product          IdentityDatabase `json:"product"`
	Kratos           IdentityDatabase `json:"kratos"`
}

// IdentityAuthority is the issued epoch that bounds local session admission.
type IdentityAuthority struct {
	ID         string
	Epoch      string
	Generation uint64
}

func (s IdentitySnapshot) Origin() IdentityOrigin {
	return IdentityOrigin{PrincipalBinding: s.PrincipalBinding,
		Product: IdentityDatabase{ClusterID: s.Product.ClusterID, Database: s.Product.Database, Schema: s.Product.Schema},
		Kratos:  IdentityDatabase{ClusterID: s.Kratos.ClusterID, Database: s.Kratos.Database, Schema: s.Kratos.Schema}}
}
