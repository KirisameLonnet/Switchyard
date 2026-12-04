package etcd

import (
	"context"
	"errors"
	"fmt"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"switchyard/internal/controller"
)

func publicationStorageFailure(stage string, err error) error {
	var etcdErr rpctypes.EtcdError
	errorType, summary := fmt.Sprintf("%T", err), "storage call failed"
	switch {
	case errors.Is(err, rpctypes.ErrTooManyOps), errors.Is(err, rpctypes.ErrGRPCTooManyOps):
		errorType, summary = "etcd-transaction-limit", "etcd rejected the transaction operation count"
	case errors.Is(err, rpctypes.ErrRequestTooLarge), errors.Is(err, rpctypes.ErrGRPCRequestTooLarge):
		errorType, summary = "etcd-request-size-limit", "etcd rejected the request size"
	case errors.Is(err, rpctypes.ErrNoSpace), errors.Is(err, rpctypes.ErrGRPCNoSpace):
		errorType, summary = "etcd-storage-quota", "etcd rejected the write because the storage quota was exhausted"
	case errors.Is(err, rpctypes.ErrTimeout), errors.Is(err, rpctypes.ErrGRPCTimeout),
		errors.Is(err, rpctypes.ErrTimeoutDueToLeaderFail), errors.Is(err, rpctypes.ErrGRPCTimeoutDueToLeaderFail),
		errors.Is(err, rpctypes.ErrTimeoutDueToConnectionLost), errors.Is(err, rpctypes.ErrGRPCTimeoutDueToConnectionLost),
		errors.Is(err, rpctypes.ErrTimeoutWaitAppliedIndex), errors.Is(err, rpctypes.ErrGRPCTimeoutWaitAppliedIndex):
		errorType, summary = "etcd-timeout", "etcd reported that the storage request timed out"
	case errors.Is(err, context.DeadlineExceeded):
		errorType, summary = "deadline-exceeded", "the storage call exceeded its deadline"
	case errors.Is(err, context.Canceled):
		errorType, summary = "request-canceled", "the storage call was canceled"
	case errors.Is(err, ErrWriterClosed):
		errorType, summary = "writer-fence-unavailable", "the independent writer fence could not be verified"
	case errors.As(err, &etcdErr):
		errorType, summary = "etcd-"+etcdErr.Code().String(), "etcd returned a storage error"
	default:
		if code := status.Code(err); code != codes.Unknown && code != codes.OK {
			errorType, summary = "grpc-"+code.String(), "the storage RPC failed"
		}
	}
	return controller.PublicationOutcomeUnknown(errorType, stage+": "+summary)
}
