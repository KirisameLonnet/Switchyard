package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type roleBindingInputPins struct {
	conditions []clientv3.Cmp
	writes     []clientv3.Op
}

type roleBindingNativeOwner struct {
	SchemaVersion string                    `json:"schemaVersion"`
	ResourceID    string                    `json:"resourceId"`
	Subject       domain.RoleBindingSubject `json:"subject"`
}

func sameRoleBindingAttachment(a, b domain.LinuxBlockProgram) bool {
	return a.NodeID == b.NodeID && a.NetworkNamespaceID == b.NetworkNamespaceID && a.Table == b.Table && a.Chain == b.Chain && a.LeaseID == b.LeaseID
}

func roleBindingNativeOwnerKeys(root string, facts compiler.LinuxAggregateBindingInputs) []string {
	ref := facts.Assignment.Interface.Scope
	base := root + "/tenants/" + component(ref.TenantID) + "/nodes/" + component(ref.NodeID) + "/namespaces/" + component(ref.NamespaceID) + "/role-binding-native-owners/"
	return []string{base + "nft-chain/" + component(facts.Lease.Table) + "/" + component(facts.Lease.Chain), base + "aggregate-ingress/" + component(facts.NativeInterface)}
}

// pinRoleBindingInputs pins an explicit aggregate to immutable role and
// consent records and the current signed native observation. It does not
// turn unknown client visibility into an individual classifier.
func (s *Store) pinRoleBindingInputs(ctx context.Context, inputs, previous domain.CompilationInputs) (roleBindingInputPins, error) {
	return s.pinRoleBindingFacts(ctx, inputs, previous, inputs.RoleBindingRemovalOnly)
}

func (s *Store) pinRoleBindingFacts(ctx context.Context, inputs, previous domain.CompilationInputs, ownedOnly bool) (roleBindingInputPins, error) {
	var empty roleBindingInputPins
	if inputs.RoleBinding == nil {
		if domain.IsRoleBindingResourceID(inputs.ResourceID) {
			return empty, controller.ErrInvalidRequest
		}
		return empty, nil
	}
	facts, err := compiler.ReadLinuxAggregateBindingInputs(inputs)
	if err != nil {
		return empty, controller.RejectCompilation(err)
	}
	claim := facts.Assignment
	var past compiler.LinuxAggregateBindingInputs
	if previous.Generation != 0 {
		past, err = compiler.ReadLinuxAggregateBindingInputs(previous)
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		if !sameRoleBindingAttachment(facts.Lease, past.Lease) {
			return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities.nodes", Details: "changing the binding attachment requires an explicit native migration"})
		}
	}
	if ownedOnly && (previous.Generation == 0 || facts.Assignment != past.Assignment || facts.NativeInterface != past.NativeInterface) {
		return empty, domain.ErrRoleBindingFacts
	}
	role, reservation := ingressSubjectKeys(s.root, inputs.TenantID, claim.Subject.SubjectID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(role), clientv3.OpGet(reservation)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return empty, err
	}
	subject, err := decodeIngressSubject(rows[0], rows[1], inputs.TenantID, claim.Subject.SubjectID)
	if err != nil {
		return empty, err
	}
	if subject.NodeID != claim.Subject.NodeID || subject.IngressPointID != claim.Subject.IngressPointID {
		return empty, controller.ErrInvalidRequest
	}
	conditions := []clientv3.Cmp{recordCondition(role, rows[0]), recordCondition(reservation, rows[1])}
	if !ownedOnly {
		signer, found := s.writer.head.routedSigner(claim.Interface.Scope.NodeRecoveryScope)
		if !found {
			return empty, domain.ErrRoleBindingFacts
		}
		stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, claim.Interface.Scope, claim.Interface.Source), claim.Interface.Scope, claim.Interface.Source, signer)
		if err != nil {
			return empty, err
		}
		confirmation, err := s.readInventoryInterfaceConfirmation(ctx, claim.Interface)
		if err != nil {
			return empty, err
		}
		view := inventoryConfirmationObservation(stream, s.writer.head)
		identity, err := domain.AssessInventoryInterfaceIdentity(claim.Interface, view, confirmation.confirmation, time.Now())
		if err != nil || identity.State != domain.InventoryIdentityConfirmed || identity.Confirmation.Revision != claim.ConfirmationRevision {
			return empty, domain.ErrRoleBindingFacts
		}
		nativeName := ""
		for _, item := range view.LastObservation.Observation.Snapshot.Interfaces {
			if item.InterfaceID == claim.Interface.InterfaceID {
				nativeName = item.NativeName
			}
		}
		if nativeName != facts.NativeInterface {
			return empty, domain.ErrRoleBindingFacts
		}
		conditions = append(conditions, stream.conditions...)
		conditions = append(conditions, confirmation.conditions...)
	}
	result := roleBindingInputPins{conditions: conditions}
	ownerKeys := roleBindingNativeOwnerKeys(s.root, facts)
	previousKeys := map[string]bool{}
	if previous.Generation != 0 {
		for _, key := range roleBindingNativeOwnerKeys(s.root, past) {
			previousKeys[key] = true
			found := false
			for _, present := range ownerKeys {
				if key == present {
					found = true
				}
			}
			if !found {
				ownerKeys = append(ownerKeys, key)
			}
		}
	}
	reads := make([]clientv3.Op, 0, len(ownerKeys))
	for _, key := range ownerKeys {
		reads = append(reads, clientv3.OpGet(key))
	}
	owners, err := s.txn(ctx).Then(reads...).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	ownerRows, err := transactionReads(owners.Responses, len(ownerKeys))
	if err != nil {
		return empty, err
	}
	ownerValue, _ := json.Marshal(roleBindingNativeOwner{SchemaVersion: "switchyard.role-binding-native-owner.v1", ResourceID: inputs.ResourceID, Subject: claim.Subject})
	for index, key := range ownerKeys {
		row := ownerRows[index]
		if row == nil && previousKeys[key] {
			return empty, domain.ErrRoleBindingFacts
		}
		if row != nil && (!immutableKV(row) || !durableAuthRecord(row, 8<<10) || !bytes.Equal(row.Value, ownerValue)) {
			return empty, domain.ErrRoleBindingFacts
		}
		result.conditions = append(result.conditions, recordCondition(key, row))
		if row == nil {
			result.writes = append(result.writes, clientv3.OpPut(key, string(ownerValue)))
		}
	}
	return result, nil
}
