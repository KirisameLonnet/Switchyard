package domain

import "net/netip"

// LinuxForwardBlock binds a drop rule to its discovered native ingress and a
// source range that belongs exclusively to the requested subject.
type LinuxForwardBlock struct {
	SubjectID string       `json:"subjectId"`
	Interface string       `json:"interface"`
	Source    netip.Prefix `json:"source"`
}

// LinuxBlockProgram is an nftables inet forwarding artifact for one leased
// chain. The node must verify the attachment and the base state before apply.
type LinuxBlockProgram struct {
	NodeID             string               `json:"nodeId"`
	NetworkNamespaceID string               `json:"networkNamespaceId"`
	NFTVersion         string               `json:"nftVersion"`
	Table              string               `json:"table"`
	Chain              string               `json:"chain"`
	LeaseID            string               `json:"leaseId"`
	ExpectedBaseDigest string               `json:"expectedBaseDigest"`
	Drop               []LinuxForwardBlock  `json:"drop"`
	Scope              *LinuxBlockScope     `json:"scope,omitempty"`
	Removal            *LinuxBindingRemoval `json:"removal,omitempty"`
}

const LinuxBindingRemovalVersion = "switchyard.linux-binding-removal.v1"

// LinuxBindingRemoval clears only the explicitly leased binding chain. It
// never deletes a hook, a table, conntrack state or another native resource.
type LinuxBindingRemoval struct {
	SchemaVersion string `json:"schemaVersion"`
	ResourceID    string `json:"resourceId"`
}

func (r LinuxBindingRemoval) Valid() bool {
	return r.SchemaVersion == LinuxBindingRemovalVersion && IsRoleBindingResourceID(r.ResourceID)
}
