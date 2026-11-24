package release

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

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/controller"
	"switchyard/internal/service/browserwrite"
)

// MaxHTTPBody allows base64 expansion of a maximal intent plus bounded IDs.
const MaxHTTPBody = ((controller.MaxCommitIntentBytes+2)/3)*4 + 16*1024

// NewBrowserHTTPHandler applies same-origin protection before decoding an
// intent submission or consulting the browser session.
func NewBrowserHTTPHandler(origin string, service *Service) (http.Handler, error) {
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	if err := RegisterHTTP(server, service); err != nil {
		return nil, err
	}
	return browserwrite.NewRestricted(origin, server)
}

// RegisterHTTP is the only supported HTTP registration for Service. The
// surrounding deployment must enforce TLS, CSRF and trusted middleware.
func RegisterHTTP(server *khttp.Server, service *Service) error {
	if server == nil || service == nil || nilValue(service.auth) || service.commit == nil {
		return invalid()
	}
	server.Route("/").POST("/v1/intent:submit", func(ctx khttp.Context) error {
		req := ctx.Request()
		if req == nil || req.URL == nil || req.URL.RawQuery != "" || req.URL.ForceQuery || req.Body == nil || req.ContentLength > MaxHTTPBody || req.Header.Get("Content-Encoding") != "" {
			return invalid()
		}
		contentType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil || contentType != "application/json" {
			return invalid()
		}
		deadline := time.Now().Add(5 * time.Second)
		if d, ok := req.Context().Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		rc := http.NewResponseController(ctx.Response())
		if rc.SetReadDeadline(deadline) != nil {
			return invalid()
		}
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		body, err := io.ReadAll(io.LimitReader(req.Body, MaxHTTPBody+1))
		if err != nil || len(body) > MaxHTTPBody || !validJSONKeys(body) {
			return invalid()
		}
		var in v1.SubmitIntentRequest
		if (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, &in) != nil {
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationReleaseServiceSubmitIntent)
		h := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			request, ok := value.(*v1.SubmitIntentRequest)
			if !ok || request == nil {
				return nil, invalid()
			}
			return service.submit(ctx, request)
		})
		out, err := h(ctx, &in)
		if err != nil {
			return err
		}
		response, ok := out.(*v1.SubmitIntentResponse)
		if !ok || response == nil {
			return unavailable("OUTCOME_UNKNOWN")
		}
		return ctx.Result(http.StatusOK, response)
	})
	return nil
}

// ProtoJSON accepts proto names as aliases; this endpoint accepts only the
// generated JSON names and rejects duplicate, null and unknown fields.
func validJSONKeys(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	allowed := map[string]bool{"tenantId": true, "resourceId": true, "requestId": true, "idempotencyKey": true, "createIfAbsent": true, "expectedRevision": true, "intentJson": true, "planHash": true}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
		if key == "expectedRevision" {
			var revision string
			if json.Unmarshal(value, &revision) != nil || revision == "" || revision[0] == '0' {
				return false
			}
			for _, digit := range revision {
				if digit < '0' || digit > '9' {
					return false
				}
			}
			if _, err := strconv.ParseUint(revision, 10, 64); err != nil {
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
