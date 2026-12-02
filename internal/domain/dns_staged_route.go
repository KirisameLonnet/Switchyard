package domain

// LinuxMeshDNSResolver identifies an existing managed resolver eligible to
// receive domain groups selected by a policy author.
type LinuxMeshDNSResolver struct {
	Scope          DNSResolverScope `json:"scope"`
	IngressDevice  string           `json:"ingressDevice"`
	TimeoutSeconds uint32           `json:"timeoutSeconds"`
}

// LinuxStagedDNSPlan narrows already-proven routes with versioned DNS sets.
// Resolver files and restart authority remain private to the node.
type LinuxStagedDNSPlan struct {
	Scope          DNSResolverScope  `json:"scope"`
	IngressDevice  string            `json:"ingressDevice"`
	TimeoutSeconds uint32            `json:"timeoutSeconds"`
	Groups         []DNSDomainGroup  `json:"groups"`
	Routes         []LinuxDNSBinding `json:"routes"`
}

type LinuxDNSBinding struct {
	SubjectID string          `json:"subjectId"`
	RuleID    string          `json:"ruleId"`
	Group     DNSGroupVersion `json:"group"`
}
