package nodeenrollment

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"unicode/utf8"

	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
)

const (
	CreatePath = "/v1/node-enrollments"
	ReadPath   = "/v1/node-enrollment"
	CancelPath = "/v1/node-enrollment:cancel"
	RedeemPath = "/v1/node-enrollment:redeem"
)

func RegisterHTTP(server *khttp.Server, s *Service) error {
	if server == nil || s == nil {
		return fmt.Errorf("node enrollment HTTP configuration is incomplete")
	}
	writes := khttp.NewServer()
	writes.Route("/").POST(CreatePath, func(ctx khttp.Context) error {
		req := &v1.CreateNodeEnrollmentRequest{}
		return post(ctx, req, func() (proto.Message, error) { return s.CreateNodeEnrollment(ctx, req) })
	})
	writes.Route("/").POST(CancelPath, func(ctx khttp.Context) error {
		req := &v1.CancelNodeEnrollmentRequest{}
		return post(ctx, req, func() (proto.Message, error) { return s.CancelNodeEnrollment(ctx, req) })
	})
	protected, err := browserwrite.NewRestricted(s.origin, writes)
	if err != nil {
		return err
	}
	server.Handle(CreatePath, protected)
	server.Handle(CancelPath, protected)
	server.Route("/").GET(ReadPath, func(ctx khttp.Context) error {
		ctx.Response().Header().Set("Cache-Control", "no-store")
		r := ctx.Request()
		if r == nil || r.URL == nil || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > 4096 {
			return enrollmentError(domain.ErrNodeEnrollmentInvalid)
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 2 || len(query["tenantId"]) != 1 || len(query["enrollmentId"]) != 1 {
			return enrollmentError(domain.ErrNodeEnrollmentInvalid)
		}
		out, err := s.GetNodeEnrollment(ctx, &v1.GetNodeEnrollmentRequest{TenantId: query.Get("tenantId"), EnrollmentId: query.Get("enrollmentId")})
		if err != nil {
			return err
		}
		return ctx.Result(http.StatusOK, out)
	})
	server.Route("/").POST(RedeemPath, func(ctx khttp.Context) error {
		r := ctx.Request()
		if r == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			return enrollmentError(domain.ErrNodeEnrollmentDenied)
		}
		req := &v1.RedeemNodeEnrollmentRequest{}
		return post(ctx, req, func() (proto.Message, error) { return s.RedeemNodeEnrollment(ctx, req) })
	})
	return nil
}

func post(ctx khttp.Context, req proto.Message, run func() (proto.Message, error)) error {
	ctx.Response().Header().Set("Cache-Control", "no-store")
	r := ctx.Request()
	const maxBody = 12 << 10
	if r == nil || r.URL == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil ||
		r.ContentLength > maxBody || r.Header.Get("Content-Encoding") != "" {
		return enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(raw) > maxBody || !utf8.Valid(raw) || protojson.Unmarshal(raw, req) != nil {
		return enrollmentError(domain.ErrNodeEnrollmentInvalid)
	}
	out, err := run()
	if err != nil {
		return err
	}
	return ctx.Result(http.StatusOK, out)
}
