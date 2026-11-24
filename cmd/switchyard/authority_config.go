package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"

	"switchyard/internal/adapters/etcd"
)

func openFencedStore(ctx context.Context, intent serveETCD, recovery serveRecovery) (*etcd.Store, func(), error) {
	intentTLS, err := etcdClientTLS(intent)
	if err != nil {
		return nil, nil, errors.New("invalid intent authority TLS configuration")
	}
	fence, closeAuthority, err := openPinnedWriter(ctx, recovery, intentTLS.Certificates[0])
	if err != nil {
		return nil, nil, err
	}
	intentTLS.VerifyConnection = fence.VerifyPeer
	client, err := connectETCD(intent.Endpoints, intentTLS)
	if err != nil {
		closeAuthority()
		return nil, nil, fmt.Errorf("etcd client: %w", err)
	}
	closeStore := func() {
		_ = client.Close()
		closeAuthority()
	}
	store, err := etcd.NewFencedCommitStore(ctx, client, intent.Root, fence)
	if err != nil {
		closeStore()
		return nil, nil, fmt.Errorf("etcd commit store: %w", err)
	}
	return store, closeStore, nil
}

func openPinnedWriter(ctx context.Context, recovery serveRecovery, writerCertificate tls.Certificate) (*etcd.WriterFence, func(), error) {
	authorityTLS, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return nil, nil, errors.New("invalid recovery authority TLS configuration")
	}
	authorityClient, err := connectETCD(recovery.ETCD.Endpoints, authorityTLS)
	if err != nil {
		return nil, nil, errors.New("cannot configure recovery authority client")
	}
	fence, err := etcd.NewWriterFence(ctx, authorityClient, recovery.HeadKey, recovery.ClusterID,
		recovery.AuthorityID, recovery.Epoch, writerCertificate)
	if err != nil {
		_ = authorityClient.Close()
		return nil, nil, fmt.Errorf("recovery authority: %w", err)
	}
	return fence, func() { _ = authorityClient.Close() }, nil
}

func openRecoveryMaintenance(ctx context.Context, recovery serveRecovery) (*etcd.WriterMaintenance, func(), error) {
	transport, err := etcdClientTLS(recovery.ETCD)
	if err != nil {
		return nil, nil, err
	}
	client, err := connectETCD(recovery.ETCD.Endpoints, transport)
	if err != nil {
		return nil, nil, err
	}
	closeClient := func() { _ = client.Close() }
	maintenance, err := etcd.LoadWriterMaintenance(ctx, client, recovery.HeadKey, recovery.ClusterID, recovery.AuthorityID, recovery.Epoch)
	if err != nil {
		closeClient()
		return nil, nil, err
	}
	return maintenance, closeClient, nil
}
