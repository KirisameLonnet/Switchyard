package localreset

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"switchyard/internal/auth/oryauth"
)

var (
	ErrInvalid  = errors.New("invalid local password reset request")
	ErrConflict = errors.New("password reset conflicts with the account or a prior operation")
	ErrPending  = errors.New("password reset outcome is unresolved; account remains closed")
)

type Phase string

const (
	Reserved  Phase = "reserved"
	Applying  Phase = "applying"
	Applied   Phase = "applied"
	Rejected  Phase = "rejected"
	Complete  Phase = "complete"
	Failed    Phase = "failed"
	Cancelled Phase = "cancelled"
)

type Request struct {
	Operation uuid.UUID
	Identity  uuid.UUID
	Retired   uuid.UUID
	Account   string
	Proof     []byte
}

type Record struct {
	Phase  Phase
	Secret []byte
}

type Ledger interface {
	HoldPasswordReset(context.Context, uuid.UUID) (func(), error)
	ReservePasswordReset(context.Context, Request) (Record, error)
	AdvancePasswordReset(context.Context, Request, Phase, Phase, []byte) error
}

type Provider interface {
	Account(context.Context, string) (string, error)
	IssueCode(context.Context, string, time.Duration) (oryauth.NativeRecoveryCode, error)
	ConsumeCode(context.Context, oryauth.NativeRecoveryCode) (oryauth.NativeResetSession, error)
	ChangePassword(context.Context, oryauth.NativeResetSession, []byte) error
	ConfirmPassword(context.Context, oryauth.NativeResetSession) (bool, error)
	RevokeIdentitySessions(context.Context, string) error
	ConfirmSessionRevoked(context.Context, oryauth.NativeResetSession) error
}

// Run closes the account before entering the provider and submits a settings
// write only after taking the reserved-to-applying transition. On a repeat
// call it reads the original flow or resumes revocation.
func Run(ctx context.Context, ledger Ledger, provider Provider, operation, identity, retired uuid.UUID, key, password []byte) error {
	if operation == uuid.Nil || identity == uuid.Nil || operation == retired || len(key) != 32 || len(password) < 12 || len(password) > 72 ||
		!utf8.Valid(password) || bytes.IndexByte(password, 0) >= 0 {
		return ErrInvalid
	}
	release, err := ledger.HoldPasswordReset(ctx, identity)
	if err != nil {
		return err
	}
	defer release()
	target := identity.String()
	account, err := provider.Account(ctx, target)
	if err != nil {
		return err
	}
	binding := append(append(make([]byte, 0, 48), operation[:]...), identity[:]...)
	proof := hmac.New(sha256.New, key)
	if retired == uuid.Nil {
		proof.Write([]byte("switchyard.local-reset.request.v1"))
	} else {
		proof.Write([]byte("switchyard.local-reset.replace.v1"))
		binding = append(binding, retired[:]...)
	}
	proof.Write(binding)
	proof.Write(password)
	request := Request{Operation: operation, Identity: identity, Retired: retired, Account: account, Proof: proof.Sum(nil)}
	defer clear(request.Proof)
	record, err := ledger.ReservePasswordReset(ctx, request)
	if err != nil || record.Phase == Complete {
		return err
	}
	if record.Phase == Failed {
		return oryauth.ErrNativeResetPassword
	}
	cipherKey := hmac.New(sha256.New, key)
	cipherKey.Write([]byte("switchyard.local-reset.session.v1"))
	secretKey := cipherKey.Sum(nil)
	block, err := aes.NewCipher(secretKey)
	clear(secretKey)
	if err != nil {
		return ErrPending
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return ErrPending
	}
	var session oryauth.NativeResetSession
	if record.Phase == Reserved {
		code, err := provider.IssueCode(ctx, target, time.Minute)
		if err != nil {
			return ErrPending
		}
		session, err = provider.ConsumeCode(ctx, code)
		if err != nil || session.Identity != target {
			return ErrPending
		}
		raw, err := json.Marshal(session)
		if err != nil {
			return ErrPending
		}
		encrypted := aead.Seal(nil, nil, raw, binding)
		clear(raw)
		if err := ledger.AdvancePasswordReset(ctx, request, Reserved, Applying, encrypted); err != nil {
			return err
		}
		record = Record{Phase: Applying, Secret: encrypted}
		if err := provider.ChangePassword(ctx, session, password); err != nil {
			if !errors.Is(err, oryauth.ErrNativeResetPassword) {
				return ErrPending
			}
			if err := ledger.AdvancePasswordReset(ctx, request, Applying, Rejected, record.Secret); err != nil {
				return err
			}
			record.Phase = Rejected
		}
	} else {
		raw, err := aead.Open(nil, nil, record.Secret, binding)
		if err != nil {
			return ErrPending
		}
		err = json.Unmarshal(raw, &session)
		clear(raw)
		if err != nil || session.Identity != target {
			return ErrPending
		}
	}
	if record.Phase == Applying {
		if applied, err := provider.ConfirmPassword(ctx, session); err != nil || !applied {
			return ErrPending
		}
		if err := ledger.AdvancePasswordReset(ctx, request, Applying, Applied, record.Secret); err != nil {
			return err
		}
	}
	if err := provider.RevokeIdentitySessions(ctx, target); err != nil {
		return ErrPending
	}
	if err := provider.ConfirmSessionRevoked(ctx, session); err != nil {
		return ErrPending
	}
	if record.Phase == Rejected {
		if err := ledger.AdvancePasswordReset(ctx, request, Rejected, Failed, nil); err != nil {
			return err
		}
		return oryauth.ErrNativeResetPassword
	}
	return ledger.AdvancePasswordReset(ctx, request, Applied, Complete, nil)
}
