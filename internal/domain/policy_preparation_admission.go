package domain

// PolicyPreparationAdmission binds one read-only task to one current node
// credential in the independent authority generation. It grants no native
// installation, routing or recovery operation.
type PolicyPreparationAdmission struct {
	Authority         IdentityAuthority      `json:"authority"`
	EnrollmentID      string                 `json:"enrollmentId"`
	CertificateSHA256 string                 `json:"certificateSha256"`
	Platform          NodeEnrollmentPlatform `json:"platform"`
}

func (a PolicyPreparationAdmission) ValidFor(scope NodeRecoveryScope) bool {
	return a.Authority.Generation > 0 && inventoryID(a.Authority.ID) && inventoryID(a.Authority.Epoch) &&
		ValidNodeEnrollmentID(a.EnrollmentID) && scope.NodeID == "node-"+a.EnrollmentID && proofDigest(a.CertificateSHA256) &&
		(a.Platform == NodeEnrollmentLinux || a.Platform == NodeEnrollmentOpenWrt || a.Platform == NodeEnrollmentOPNsense)
}
