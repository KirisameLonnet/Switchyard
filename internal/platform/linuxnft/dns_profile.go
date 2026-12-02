package linuxnft

// LinuxDNSProfile identifies one locally provisioned, supervised DNS-only
// process and the nftables prerouting attachment it may populate. Paths come
// from private node configuration, never from a policy draft.
type LinuxDNSProfile struct {
	Directory        string `json:"directory"`
	DnsmasqPath      string `json:"dnsmasqPath"`
	NFTPath          string `json:"nftPath"`
	NFTVersion       string `json:"nftVersion"`
	Table            string `json:"table"`
	Chain            string `json:"chain"`
	HookChain        string `json:"hookChain"`
	HookPriority     int    `json:"hookPriority"`
	IngressInterface string `json:"ingressInterface"`
	LeaseID          string `json:"leaseId"`
	NamespaceDevice  uint64 `json:"namespaceDevice"`
	NamespaceInode   uint64 `json:"namespaceInode"`
}
