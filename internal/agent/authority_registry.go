package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

var (
	// ErrAuthorityUnknown reports an artifact from an authority outside the
	// node's trust set.
	ErrAuthorityUnknown = errors.New("artifact authority is not trusted by this node")
	// ErrAuthorityNotActive reports an artifact from a trusted authority other
	// than the control plane the node is currently connected to.
	ErrAuthorityNotActive = errors.New("artifact authority is not the node's active control plane")
	// ErrAuthorityRollback reports an artifact that is not newer than what the
	// node already accepted from the same authority.
	ErrAuthorityRollback = errors.New("artifact authority generation is older than the node's record for it")
	// ErrAuthorityRegistry reports an unreadable or unwritable registry file.
	ErrAuthorityRegistry = errors.New("node authority registry is unavailable")
)

const authorityRegistryVersion = "switchyard.node-authority-registry.v1"

// authorityMark is the newest epoch and generation accepted from one authority.
type authorityMark struct {
	Epoch      string `json:"epoch"`
	Generation uint64 `json:"generation"`
}

type authorityRegistryState struct {
	Version string                   `json:"schemaVersion"`
	Active  string                   `json:"active,omitempty"`
	Marks   map[string]authorityMark `json:"marks,omitempty"`
}

// AuthorityRegistry is the node's per-authority fence state for a two-site
// control plane. Each trusted authority has its own high-water mark, so a
// handover to the peer never lowers or erases what the first authority was
// accepted up to, and a failback cannot replay the first authority's old
// artifacts. Only the authority of the control plane the node is currently
// connected to is active; the trust set is fixed by configuration.
//
// Installed rules are untouched by a change of the active authority: the new
// authority issues fresh artifacts that pass through the normal path.
type AuthorityRegistry struct {
	mu      sync.Mutex
	path    string
	trusted []string
	state   authorityRegistryState
}

// OpenAuthorityRegistry loads (or creates) the registry stored at path. A
// stored active authority or mark for an authority that is no longer trusted
// is an error, not silently dropped, because it means the trust set was
// narrowed under recorded state.
func OpenAuthorityRegistry(path string, trusted []string, active string) (*AuthorityRegistry, error) {
	if !filepath.IsAbs(path) || len(trusted) == 0 || slices.Contains(trusted, "") || !slices.Contains(trusted, active) {
		return nil, ErrAuthorityRegistry
	}
	r := &AuthorityRegistry{path: path, trusted: slices.Clone(trusted), state: authorityRegistryState{Version: authorityRegistryVersion, Active: active}}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.state.Marks = map[string]authorityMark{}
		return r, r.persist()
	case err != nil:
		return nil, ErrAuthorityRegistry
	}
	var stored authorityRegistryState
	if json.Unmarshal(raw, &stored) != nil || stored.Version != authorityRegistryVersion {
		return nil, ErrAuthorityRegistry
	}
	for id := range stored.Marks {
		if !slices.Contains(trusted, id) {
			return nil, ErrAuthorityRegistry
		}
	}
	if stored.Marks == nil {
		stored.Marks = map[string]authorityMark{}
	}
	stored.Active = active
	r.state = stored
	return r, r.persist()
}

func (r *AuthorityRegistry) persist() error {
	raw, err := json.Marshal(r.state)
	if err != nil {
		return ErrAuthorityRegistry
	}
	temp := r.path + ".tmp"
	file, err := os.OpenFile(temp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return ErrAuthorityRegistry
	}
	_, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || os.Rename(temp, r.path) != nil {
		return ErrAuthorityRegistry
	}
	return nil
}

// Active returns the authority of the control plane the node is using.
func (r *AuthorityRegistry) Active() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Active
}

// SetActive makes a trusted authority the one artifacts are accepted from.
func (r *AuthorityRegistry) SetActive(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.trusted, id) {
		return ErrAuthorityUnknown
	}
	if r.state.Active == id {
		return nil
	}
	previous := r.state.Active
	r.state.Active = id
	if err := r.persist(); err != nil {
		r.state.Active = previous
		return err
	}
	return nil
}

// Check reports whether an artifact's authority position would be accepted,
// without recording anything. The position must belong to the active authority
// and not be older than the recorded mark for that authority; the same
// generation is acceptable only with the same epoch, so a replay of an
// accepted position keeps working while an older or conflicting one does not.
func (r *AuthorityRegistry) Check(authorityID, epoch string, generation uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.trusted, authorityID) {
		return ErrAuthorityUnknown
	}
	if authorityID != r.state.Active {
		return ErrAuthorityNotActive
	}
	return r.rollbackLocked(authorityID, epoch, generation)
}

func (r *AuthorityRegistry) rollbackLocked(authorityID, epoch string, generation uint64) error {
	mark, seen := r.state.Marks[authorityID]
	if seen && (generation < mark.Generation || generation == mark.Generation && epoch != mark.Epoch) {
		return ErrAuthorityRollback
	}
	return nil
}

// Record advances the authority's mark to a position whose artifact has passed
// every validation and taken effect. Calling it before that would let an
// artifact that later fails raise the mark and lock out the authority's valid
// artifacts, so callers record only at the commit point. It never lowers a
// mark and does not require the authority to be active: the artifact was
// accepted while it was.
func (r *AuthorityRegistry) Record(authorityID, epoch string, generation uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.trusted, authorityID) {
		return ErrAuthorityUnknown
	}
	if err := r.rollbackLocked(authorityID, epoch, generation); err != nil {
		return err
	}
	mark, seen := r.state.Marks[authorityID]
	if seen && mark.Generation == generation {
		return nil
	}
	r.state.Marks[authorityID] = authorityMark{Epoch: epoch, Generation: generation}
	if err := r.persist(); err != nil {
		if seen {
			r.state.Marks[authorityID] = mark
		} else {
			delete(r.state.Marks, authorityID)
		}
		return err
	}
	return nil
}

// Admit is Check followed by Record, for callers whose acceptance is a single
// atomic step.
func (r *AuthorityRegistry) Admit(authorityID, epoch string, generation uint64) error {
	if err := r.Check(authorityID, epoch, generation); err != nil {
		return err
	}
	return r.Record(authorityID, epoch, generation)
}

// Mark returns the recorded position of an authority.
func (r *AuthorityRegistry) Mark(authorityID string) (epoch string, generation uint64, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	mark, ok := r.state.Marks[authorityID]
	return mark.Epoch, mark.Generation, ok
}

// Trusts reports whether authorityID is in the node's fixed trust set.
func (r *AuthorityRegistry) Trusts(authorityID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.trusted, authorityID)
}
