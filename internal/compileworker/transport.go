package compileworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/observability"
)

const (
	Path             = "/internal/v1/compile"
	maxRequestBytes  = 8 << 20
	maxResponseBytes = 6 << 20
)

type response struct {
	Protocol string                     `json:"protocol"`
	Input    string                     `json:"inputSha256"`
	Result   *Result                    `json:"result,omitempty"`
	Rejected *controller.PlanDiagnostic `json:"rejected,omitempty"`
}

type Remote struct {
	endpoint string
	http     *http.Client
}

func NewRemote(endpoint string, trust *tls.Config) (*Remote, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || trust == nil || trust.RootCAs == nil ||
		len(trust.Certificates) != 1 || trust.InsecureSkipVerify {
		return nil, errors.New("invalid compiler worker HTTPS configuration")
	}
	u.Path = Path
	transport := &http.Transport{
		TLSClientConfig: trust.Clone(), ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 2 * time.Second, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8,
	}
	return &Remote{endpoint: u.String(), http: &http.Client{
		Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (r *Remote) Close() { r.http.CloseIdleConnections() }

func (r *Remote) Check(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, r.endpoint, nil)
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	reply, err := r.http.Do(request)
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent || reply.Header.Get("Switchyard-Compile-Protocol") != protocol {
		return controller.ErrOutcomeUnknown
	}
	return nil
}

func (r *Remote) Compile(ctx context.Context, input Request) (_ Result, err error) {
	ctx, done := observability.Begin(ctx, "api", "invoke_compiler", trace.SpanKindClient)
	observability.OperationID(ctx, input.OperationID)
	defer func() { done(err) }()
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > maxRequestBytes {
		return Result{}, controller.ErrPlanRejected
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(raw))
	if err != nil {
		return Result{}, controller.ErrOutcomeUnknown
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Switchyard-Compile-Protocol", protocol)
	observability.TraceContext.Inject(ctx, propagation.HeaderCarrier(request.Header))
	reply, err := r.http.Do(request)
	if err != nil {
		return Result{}, controller.ErrOutcomeUnknown
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK && reply.StatusCode != http.StatusUnprocessableEntity {
		return Result{}, controller.ErrOutcomeUnknown
	}
	var decoded response
	if err := decode(io.LimitReader(reply.Body, maxResponseBytes+1), &decoded); err != nil ||
		decoded.Protocol != protocol || decoded.Input != contentDigest(raw) {
		return Result{}, controller.ErrOutcomeUnknown
	}
	if reply.StatusCode == http.StatusUnprocessableEntity && decoded.Rejected != nil && decoded.Result == nil {
		rejected := decoded.Rejected
		if rejected.Code == "compile-limit-exceeded" {
			return Result{}, controller.RejectCompilation(compiler.ErrPolicyClassLimit)
		}
		return Result{}, controller.RejectCompilation(compiler.CompileDiagnostic{Code: rejected.Code, Field: rejected.Field, NodeID: rejected.NodeID})
	}
	if reply.StatusCode != http.StatusOK || decoded.Result == nil || decoded.Rejected != nil {
		return Result{}, controller.ErrOutcomeUnknown
	}
	return *decoded.Result, validateResult(input, *decoded.Result)
}

func Handler(concurrency int) http.Handler {
	slots := make(chan struct{}, concurrency)
	mux := http.NewServeMux()
	mux.HandleFunc("HEAD "+Path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Switchyard-Compile-Protocol", protocol)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST "+Path, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Switchyard-Compile-Protocol") != protocol {
			http.Error(w, "compiler protocol version required", http.StatusUnsupportedMediaType)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			observability.Event("compiler", "busy")
			http.Error(w, "compiler busy", http.StatusServiceUnavailable)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
		var input Request
		if err != nil || decode(bytes.NewReader(raw), &input) != nil {
			http.Error(w, "invalid compiler input", http.StatusBadRequest)
			return
		}
		ctx := observability.TraceContext.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		ctx, done := observability.Begin(ctx, "compiler", "receive", trace.SpanKindServer)
		observability.OperationID(ctx, input.OperationID)
		result, err := (Local{}).Compile(ctx, input)
		done(err)
		message := response{Protocol: protocol, Input: contentDigest(raw)}
		status := http.StatusOK
		switch {
		case err == nil:
			message.Result = &result
		case errors.Is(err, controller.ErrPlanRejected):
			status = http.StatusUnprocessableEntity
			diagnostic, _ := controller.CompilationRejectionDiagnostic(err)
			message.Rejected = &diagnostic
		default:
			http.Error(w, "compiler unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(message)
	})
	return mux
}

func decode(r io.Reader, dst any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing compiler data")
	}
	return nil
}

func contentDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
