package preview

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

const MaxHTTPBody = ((controller.MaxCommitIntentBytes+2)/3)*4 + 16*1024

// NewHTTPHandler owns its Kratos server and always applies the restricted
// browser guard. No unguarded HTTP registration is exported. This is not a
// production authentication, storage, authorization or recovery constructor.
func NewHTTPHandler(origin string, service *Service) (http.Handler, error) {
	if service == nil || nilValue(service.auth) || nilValue(service.query) || service.slots == nil {
		return nil, fmt.Errorf("configured preview service is required")
	}
	server := khttp.NewServer(khttp.Timeout(15 * time.Second))
	server.Route("/").POST("/v1/intent:preview", func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || r.ContentLength > MaxHTTPBody || r.Header.Get("Content-Encoding") != "" {
			logPreviewRejection(ctx, "INVALID_REQUEST", "invalid-http-envelope", "http", "")
			return invalid()
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			logPreviewRejection(ctx, "INVALID_REQUEST", "invalid-content-type", "http", "")
			return invalid()
		}
		deadline := time.Now().Add(5 * time.Second)
		if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		rc := http.NewResponseController(ctx.Response())
		if rc.SetReadDeadline(deadline) != nil {
			logPreviewRejection(ctx, "INVALID_REQUEST", "deadline-failed", "http", "")
			return invalid()
		}
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxHTTPBody+1))
		if err != nil || len(body) > MaxHTTPBody || !validBody(body) {
			logPreviewRejection(ctx, "INVALID_REQUEST", "invalid-body", "http", "")
			return invalid()
		}
		var in v1.PreviewIntentRequest
		if (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(body, &in) != nil {
			logPreviewRejection(ctx, "INVALID_REQUEST", "unmarshal-failed", "http", "")
			return invalid()
		}
		khttp.SetOperation(ctx, v1.OperationPreviewServicePreviewIntent)
		h := ctx.Middleware(func(ctx context.Context, value any) (any, error) {
			request, ok := value.(*v1.PreviewIntentRequest)
			if !ok || request == nil {
				return nil, invalid()
			}
			return service.preview(ctx, request)
		})
		out, err := h(ctx, &in)
		if err != nil {
			return err
		}
		reply, ok := out.(*v1.PreviewIntentResponse)
		if !ok || reply == nil {
			return unavailable()
		}
		data, err := (protojson.MarshalOptions{EmitUnpopulated: true}).Marshal(reply)
		if err != nil || len(data) > MaxResponseBytes {
			return unavailable()
		}
		ctx.Response().Header().Set("Content-Type", "application/json")
		n, err := ctx.Response().Write(data)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		return nil
	})
	guard, err := browserwrite.NewRestricted(origin, server)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		guard.ServeHTTP(w, r)
	}), nil
}

// The request contains only scalar fields. Reject protobuf aliases, duplicate
// names, unknown fields, null and noncanonical revision text before protojson.
func validBody(data []byte) bool {
	if !utf8.Valid(data) || !validJSONUnicode(data) {
		return false
	}
	allowed := map[string]bool{"tenantId": true, "resourceId": true, "expectedRevision": true, "candidate": true, "createIfAbsent": true, "expectedInputGeneration": true}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return false
		}
		if key == "expectedRevision" || key == "expectedInputGeneration" {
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
	count := 4
	if seen["expectedInputGeneration"] {
		count++
	}
	if err != nil || token != json.Delim('}') || len(seen) != count || seen["expectedRevision"] == seen["createIfAbsent"] {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}

// encoding/json replaces unpaired surrogate escapes; reject them instead of
// silently changing an ID. JSON framing remains the decoder's responsibility.
func validJSONUnicode(content []byte) bool {
	inString := false
	for i := 0; i < len(content); i++ {
		if !inString {
			if content[i] == '"' {
				inString = true
			}
			continue
		}
		if content[i] == '"' {
			inString = false
			continue
		}
		if content[i] != '\\' {
			continue
		}
		i++
		if i >= len(content) {
			return false
		}
		if content[i] != 'u' {
			continue
		}
		if i+4 >= len(content) {
			return false
		}
		value, err := strconv.ParseUint(string(content[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value >= 0xd800 && value <= 0xdbff {
			if i+6 >= len(content) || content[i+1] != '\\' || content[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(content[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return !inString
}
