package main

import (
	"context"
	"errors"
	"fmt"

	"switchyard/internal/adapters/etcd"
)

func openFencedStore(ctx context.Context, intent serveETCD, recovery serveRecovery) (*etcd.Store, func(), error) {
	authorityTLS, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return nil, nil, errors.New("invalid recovery authority TLS configuration")
	}
	authorityClient, err := connectETCD(recovery.ETCD.Endpoints, authorityTLS)
	if err != nil {
		return nil, nil, errors.New("cannot configure recovery authority client")
	}
	intentTLS, err := etcdClientTLS(intent)
	if err != nil {
		_ = authorityClient.Close()
		return nil, nil, errors.New("invalid intent authority TLS configuration")
	}
	fence, err := etcd.NewWriterFence(ctx, authorityClient, recovery.HeadKey, recovery.ClusterID,
		recovery.AuthorityID, recovery.Epoch, intentTLS.Certificates[0])
	if err != nil {
		_ = authorityClient.Close()
		return nil, nil, fmt.Errorf("recovery authority: %w", err)
	}
	intentTLS.VerifyConnection = fence.VerifyPeer
	client, err := connectETCD(intent.Endpoints, intentTLS)
	if err != nil {
		_ = authorityClient.Close()
		return nil, nil, fmt.Errorf("etcd client: %w", err)
	}
	closeStore := func() {
		_ = client.Close()
		_ = authorityClient.Close()
	}
	store, err := etcd.NewFencedCommitStore(ctx, client, intent.Root, fence)
	if err != nil {
		closeStore()
		return nil, nil, fmt.Errorf("etcd commit store: %w", err)
	}
	return store, closeStore, nil
}
