package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

type ingressSubjectQuery struct {
	store      *etcd.Store
	authorizer *authorizer.Authorizer
}

func (q ingressSubjectQuery) ReadSubject(ctx context.Context, principal inventory.Principal, tenant, subject string) (*inventory.SubjectRecord, error) {
	use := domain.AuthUseRequest{TenantID: tenant, ActorID: principal.ID, ResourceID: subject, Operation: domain.AuthOperationInventoryRead}
	for attempt := 0; attempt < 2; attempt++ {
		grant, err := q.authorizer.AuthorizeSubjectRead(ctx, principal.ID, tenant, subject)
		if err == controller.ErrForbidden {
			return nil, inventory.ErrSubjectForbidden
		}
		if err != nil {
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		}
		fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, use, grant.Decision)
		if err != nil {
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		}
		record, err := q.store.LookupIngressSubject(ctx, tenant, subject, principal.ID, fence)
		if err == controller.ErrAuthorizationChanged {
			continue
		}
		if err == controller.ErrAuthorizationUnknown {
			return nil, inventory.ErrSubjectAuthorizationUnavailable
		}
		if err != nil {
			return nil, err
		}
		if record == nil {
			return nil, inventory.ErrSubjectNotFound
		}
		return &inventory.SubjectRecord{
			TenantID: record.TenantID, NodeID: record.NodeID, IngressPointID: record.IngressPointID,
			SubjectID: record.SubjectID, Alias: record.Alias, AliasRevision: record.AliasRevision, State: inventory.Unmanaged,
		}, nil
	}
	return nil, inventory.ErrSubjectAuthorizationUnavailable
}

func runRegisterIngressSubject(args []string) error {
	usage := errors.New("usage: switchyard register-ingress-subject --config FILE --subject FILE")
	flags := flag.NewFlagSet("register-ingress-subject", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, subjectFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&subjectFile, "subject", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !subjectFile.set {
		return usage
	}
	var config blockAuthorityConfig
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || config.Intent.Root == "" {
		return errors.New("invalid private authority configuration")
	}
	raw, err := readPrivateBootstrapFile(subjectFile.value, etcd.MaxIngressSubjectRecord)
	if err != nil {
		return errors.New("invalid private ingress subject file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	store, closeStore, err := openFencedStore(ctx, config.Intent, config.Recovery)
	if err != nil {
		return err
	}
	defer closeStore()
	return store.RegisterIngressSubject(ctx, raw)
}
