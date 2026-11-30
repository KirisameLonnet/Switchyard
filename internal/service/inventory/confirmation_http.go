package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/service/browserwrite"
)

func invalidConfirmation() error {
	return kerrors.BadRequest("INVALID_REQUEST", "A valid exact interface, observation and revision are required")
}

// This dedicated POST handler is installed behind the same direct-TLS origin
// and browser protections as intent submissions. Generated registration cannot
// bypass its bounded strict decoder.
func NewConfirmationHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if !service.configured() || isNil(service.confirmer) {
		return nil, invalidConfirmation()
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").POST("/v1/inventory/interface:confirm", func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || r.ContentLength > 8<<10 || r.Header.Get("Content-Encoding") != "" {
			return invalidConfirmation()
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			return invalidConfirmation()
		}
		deadline := time.Now().Add(5 * time.Second)
		if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		controller := http.NewResponseController(ctx.Response())
		if controller.SetReadDeadline(deadline) != nil {
			return invalidConfirmation()
		}
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
		raw, err := io.ReadAll(io.LimitReader(r.Body, (8<<10)+1))
		if err != nil || len(raw) > 8<<10 || !validConfirmationJSON(raw) {
			return invalidConfirmation()
		}
		var request v1.ConfirmInterfaceIdentityRequest
		if (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, &request) != nil {
			return invalidConfirmation()
		}
		khttp.SetOperation(ctx, v1.OperationInventoryServiceConfirmInterfaceIdentity)
		handler := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			req, ok := value.(*v1.ConfirmInterfaceIdentityRequest)
			if !ok || req == nil {
				return nil, invalidConfirmation()
			}
			return service.confirmInterface(ctx, req)
		})
		out, err := handler(ctx, &request)
		if err != nil {
			return err
		}
		response, ok := out.(*v1.ConfirmInterfaceIdentityResponse)
		if !ok || response == nil {
			return kerrors.InternalServer("INVENTORY_INCONSISTENT", "Inventory data is inconsistent")
		}
		return ctx.Result(http.StatusOK, response)
	})
	return browserwrite.NewRestricted(origin, server)
}

func validConfirmationJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	allowed := map[string]bool{"tenantId": true, "nodeId": true, "namespaceId": true, "ingressPointId": true, "sourceKind": true, "sourceKey": true, "interfaceId": true, "operationId": true, "expectedRevision": true, "observationSha256": true}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value string
		if decoder.Decode(&value) != nil {
			return false
		}
		if key == "expectedRevision" {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || strconv.FormatUint(n, 10) != value {
				return false
			}
		}
		if key == "sourceKind" {
			kind, known := v1.InventorySourceKind_value[value]
			if !known || kind == 0 {
				return false
			}
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}
