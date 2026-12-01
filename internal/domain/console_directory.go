package domain

// ConsoleAccess describes only the authenticated actor's exact grants. It
// supplies navigation choices, never authority for a later read or mutation.
type ConsoleAccess struct {
	TenantID              string
	AuthorizationRevision uint64
	Resources             []ConsoleResourceAccess
}

type ConsoleResourceAccess struct {
	ResourceID   string
	Operations   []string
	Kind         string
	Revision     *uint64
	Availability string
	LibraryID    string
	EgressID     string
	Alias        string
	RoleSubject  *RoleBindingSubject
}
