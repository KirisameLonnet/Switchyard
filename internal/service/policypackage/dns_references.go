package policypackage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type dnsGroupReader interface {
	LookupDNSDomainGroup(context.Context, domain.DNSRuleSourceScope, domain.AuthFencePreconditions, string, *uint64) (domain.DNSDomainGroupRecord, error)
}

func (s *Service) authorizeDraftDomainGroups(ctx context.Context, actor, tenant string, candidate []byte, expected domain.AuthFencePreconditions) error {
	digest := sha256.Sum256(candidate)
	analysis, err := compiler.AnalyzePolicyDraftSnapshot(tenant, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "draft-dns-references", Digest: hex.EncodeToString(digest[:]), Content: candidate})
	if err != nil {
		return domain.ErrPolicyPackageInvalid
	}
	if len(analysis.DNSConditions) == 0 {
		return nil
	}
	reader, ok := s.store.(dnsGroupReader)
	if !ok {
		return controller.ErrServiceNotConfigured
	}
	verified := map[domain.DNSGroupVersion]bool{}
	libraries := map[domain.DNSRuleSourceScope]bool{}
	for _, condition := range analysis.DNSConditions {
		for _, ref := range condition.Groups {
			if verified[ref] {
				continue
			}
			scope := domain.DNSRuleSourceScope{TenantID: tenant, LibraryID: ref.LibraryID}
			if !libraries[scope] {
				resource := scope.ResourceID()
				grant, err := s.authorize.AuthorizeIntentRead(ctx, actor, tenant, resource)
				if err != nil {
					return err
				}
				read, err := packageFence(grant, actor, tenant, resource, controller.IntentReadOperation)
				if err != nil {
					return err
				}
				if read != expected {
					return controller.ErrAuthorizationChanged
				}
				libraries[scope] = true
			}
			record, err := reader.LookupDNSDomainGroup(ctx, scope, expected, ref.GroupID, &ref.Revision)
			if errors.Is(err, controller.ErrIntentNotFound) || err == nil && record.Group.Version != ref {
				return domain.ErrPolicyPackageDomainGroup
			}
			if err != nil {
				return err
			}
			verified[ref] = true
		}
	}

	return nil
}
