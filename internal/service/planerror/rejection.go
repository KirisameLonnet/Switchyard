package planerror

import (
	kerrors "github.com/go-kratos/kratos/v2/errors"

	"switchyard/internal/controller"
)

// Rejected maps a known plan rejection to the shared HTTP and gRPC status.
func Rejected(err error) error {
	status := kerrors.New(412, "PLAN_REJECTED", "The candidate cannot compile with the current inputs")
	if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); ok {
		metadata := map[string]string{"compileCode": diagnostic.Code}
		if diagnostic.Field != "" {
			metadata["compileField"] = diagnostic.Field
		}
		if diagnostic.NodeID != "" {
			metadata["compileNodeId"] = diagnostic.NodeID
		}
		return status.WithMetadata(metadata)
	}
	return status
}
