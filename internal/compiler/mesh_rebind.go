package compiler

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"switchyard/internal/domain"
)

const (
	MeshRetiredRole          = "mesh-retired-role"
	MeshRebindRequired       = "mesh-rebind-required"
	MeshRetirementUnverified = "mesh-retirement-unverified"
)

// MeshPathRebind records a user's explicit replacement in the frozen input
// generation. The store independently verifies the referenced retirement and
// draft on every use of that generation.
type MeshPathRebind struct {
	Replaces       string   `json:"replaces"`
	RetirementWork string   `json:"retirementWork"`
	WithdrawnPaths []string `json:"withdrawnPaths"`
	DraftRevision  int64    `json:"draftRevision"`
	DraftDigest    string   `json:"draftSha256"`
}

// MeshPathIdentity identifies an immutable path without depending on
// observations or on the old role still being readable as an active subject.
func MeshPathIdentity(path MeshRouteInput) string {
	r := path.Request
	raw, err := json.Marshal([]any{r.TenantID, path.BaseRevision, r.Origin, path.OriginIngressPointID,
		r.SubjectID, path.EgressID, r.Exit, r.Class, r.PacketLength})
	if err != nil {
		return ""
	}
	return policyDigest(raw)
}

func MeshRebindMatches(old, next MeshRouteInput) bool {
	a, b := old.Request, next.Request
	class := b.Class
	class.Source = a.Class.Source
	return a.TenantID == b.TenantID &&
		a.Origin.Scope.NodeID != b.Origin.Scope.NodeID && a.SubjectID != b.SubjectID &&
		a.Exit.Scope == b.Exit.Scope && a.PacketLength == b.PacketLength &&
		reflect.DeepEqual(a.Class, class)
}

// PFRetirementCoversPublishedPath joins a verified historical path to the
// exact source and native ingress proved by the online peer's signed Work.
func PFRetirementCoversPublishedPath(path MeshRouteInput, pins []MeshPathPin, proof domain.PFScopeRetirementSuccessor) bool {
	r := path.Request
	if r.Origin.Scope != proof.Retired || r.Exit.Scope != proof.Peer.Scope ||
		r.Class.Source.First != r.Class.Source.Last || r.Class.Destination.First != r.Class.Destination.Last ||
		r.Previous == nil {
		return false
	}
	origin := RouteScope{NodeID: proof.Retired.NodeID, NamespaceID: proof.Retired.NamespaceID}
	exit := RouteScope{NodeID: proof.Peer.Scope.NodeID, NamespaceID: proof.Peer.Scope.NamespaceID}
	count := 0
	for _, pin := range pins {
		if pin.SubjectID != r.SubjectID || pin.OriginIngressPointID != path.OriginIngressPointID ||
			pin.Source != r.Class.Source.First || pin.Destination != r.Class.Destination.First ||
			pin.EgressID != path.EgressID || !reflect.DeepEqual(pin.Choice, *r.Previous) ||
			pin.Terminal != RoutePlatformOpenWrt || !slices.Equal(pin.Forward, []RouteScope{origin, exit}) ||
			!slices.Equal(pin.Return, []RouteScope{exit, origin}) || len(pin.ForwardNative) != 2 {
			continue
		}
		ingress := pin.ForwardNative[1].Ingress
		if ingress != "" && slices.Contains(proof.Peer.Sources, domain.LinuxForwardBlock{
			SubjectID: pin.SubjectID, Interface: ingress, Source: netip.PrefixFrom(pin.Source, pin.Source.BitLen()),
		}) {
			count++
		}
	}
	return count == 1
}

func MeshDraftRoutesPath(policy domain.Policy, path MeshRouteInput) (bool, error) {
	packets := path.Request.Class
	regions, err := ClassifyPolicyTraffic(policy, netip.PrefixFrom(packets.Source.First, packets.Source.First.BitLen()))
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(regions, func(region PolicyTrafficClass) bool {
		return classOverlaps(region.PacketClass, packets) && region.Action != nil && region.Action.Kind == domain.ActionRoute
	}), nil
}
