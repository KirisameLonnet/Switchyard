package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	khttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/localreset"
	"switchyard/internal/auth/oryauth"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/browserwrite"
	"switchyard/internal/service/inventory"
)

var errAccountCredentialUnavailable = errors.New("account credential administration is not configured")

type localAccountConsole struct {
	accounts   *postgres.LocalSessions
	grants     *postgres.GrantLedger
	facts      authorizer.Facts
	provider   *oryauth.NativePasswordRecovery
	key        []byte
	namespace  string
	owner      uuid.UUID
	ownerActor string
}

func attachLocalAccounts(server *khttp.Server, config serveConfig, roots *x509.CertPool, auth inventory.Authenticator,
	accounts *postgres.LocalSessions, store *etcd.Store, ledger *postgres.GrantLedger, admission identityAdmission, ownerIdentity string) error {
	owner, err := uuid.Parse(ownerIdentity)
	if err != nil || owner == uuid.Nil || owner.String() != ownerIdentity {
		return postgres.ErrInvalid
	}
	ownerActor, err := oryauth.LocalPrincipalID(config.Ory.PrincipalBinding, ownerIdentity)
	if err != nil {
		return err
	}
	service := localAccountConsole{accounts: accounts, grants: ledger, facts: store, namespace: config.Ory.PrincipalBinding, owner: owner, ownerActor: ownerActor}
	if config.Ory.AccountAdminSocket != "" || config.Ory.AccountOperationKeyFile != "" {
		if config.Ory.AccountAdminSocket == config.BootstrapSocket {
			return oryauth.ErrNativeReset
		}
		service.provider, err = oryauth.NewNativePasswordRecovery(config.Ory.AccountAdminSocket, config.Ory.Whoami,
			config.BrowserOrigin, roots, store.IdentityProviderVerifier())
		if err != nil {
			return err
		}
		service.key, err = readPrivateBootstrapFile(config.Ory.AccountOperationKeyFile, sha256.Size)
		if err != nil || len(service.key) != sha256.Size {
			clear(service.key)
			return errAccountCredentialUnavailable
		}
	}
	server.Route("/").GET("/v1/local-accounts", func(ctx khttp.Context) error {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		release, err := admission.hold(bounded)
		cancel()
		if err != nil {
			return localAccountError(err)
		}
		defer release()
		if err := service.authorize(ctx, auth); err != nil {
			return err
		}
		r := ctx.Request()
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(r.URL.RawQuery) > 256 || r.URL.ForceQuery || r.ContentLength != 0 || len(query) > 1 {
			return localAccountError(postgres.ErrInvalid)
		}
		page := query.Get("pageToken")
		if len(query) == 1 && (len(query["pageToken"]) != 1 || !oryauth.ValidLocalAccountName(page)) {
			return localAccountError(postgres.ErrInvalid)
		}
		accounts, next, err := service.accounts.ListManagedLocalAccounts(ctx, page)
		if err != nil {
			return localAccountError(err)
		}
		response := &v1.ListLocalAccountsResponse{Accounts: make([]*v1.LocalAccount, 0, len(accounts)), NextPageToken: next,
			CredentialOperationsAvailable: service.provider != nil}
		for _, account := range accounts {
			message, err := service.accountMessage(account)
			if err != nil {
				return localAccountError(err)
			}
			response.Accounts = append(response.Accounts, message)
		}
		return ctx.Result(http.StatusOK, response)
	})
	write := khttp.NewServer(khttp.Timeout(30 * time.Second))
	write.Route("/").POST("/v1/local-accounts:create", func(ctx khttp.Context) error {
		if err := service.authorize(ctx, auth); err != nil {
			return err
		}
		var input v1.CreateLocalAccountRequest
		if _, err := readLocalAccountRequest(ctx, &input); err != nil {
			return localAccountError(err)
		}
		password := []byte(input.Password)
		input.Password = ""
		defer clear(password)
		account, err := service.create(ctx, input.Username, input.OperationId, password)
		return service.accountResult(ctx, account, err)
	})
	write.Route("/").POST("/v1/local-accounts:setEnabled", func(ctx khttp.Context) error {
		if err := service.authorize(ctx, auth); err != nil {
			return err
		}
		var input v1.SetLocalAccountEnabledRequest
		fields, err := readLocalAccountRequest(ctx, &input)
		var expected string
		if err != nil || len(fields) != 4 || (string(fields["enabled"]) != "true" && string(fields["enabled"]) != "false") ||
			json.Unmarshal(fields["expectedCredentialVersion"], &expected) != nil || strconv.FormatUint(input.ExpectedCredentialVersion, 10) != expected {
			return localAccountError(postgres.ErrInvalid)
		}
		account, err := service.setEnabled(ctx, input.Username, input.OperationId, input.ExpectedCredentialVersion, input.Enabled)
		return service.accountResult(ctx, account, err)
	})
	write.Route("/").POST("/v1/local-accounts:resetPassword", func(ctx khttp.Context) error {
		if err := service.authorize(ctx, auth); err != nil {
			return err
		}
		var input v1.ResetLocalAccountPasswordRequest
		if _, err := readLocalAccountRequest(ctx, &input); err != nil {
			return localAccountError(err)
		}
		password := []byte(input.Password)
		input.Password = ""
		defer clear(password)
		account, err := service.reset(ctx, input.Username, input.OperationId, password)
		return service.accountResult(ctx, account, err)
	})
	guard, err := browserwrite.NewRestricted(config.BrowserOrigin, admission.guardAccessChange(write))
	if err != nil {
		return err
	}
	for _, path := range []string{"/v1/local-accounts:create", "/v1/local-accounts:setEnabled", "/v1/local-accounts:resetPassword"} {
		server.Handle(path, guard)
	}
	return nil
}

func (s localAccountConsole) authorize(ctx khttp.Context, auth inventory.Authenticator) error {
	actor, err := tenantMemberActor(ctx, auth)
	if err != nil {
		return err
	}
	if actor != s.ownerActor {
		return localAccountError(controller.ErrForbidden)
	}
	return nil
}

func (s localAccountConsole) create(ctx context.Context, username, operation string, password []byte) (postgres.ManagedLocalAccount, error) {
	op, err := accountOperationID(username, operation)
	if err != nil || !oryauth.ValidNewLocalPassword(password) {
		return postgres.ManagedLocalAccount{}, postgres.ErrInvalid
	}
	if s.provider == nil {
		return postgres.ManagedLocalAccount{}, errAccountCredentialUnavailable
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("switchyard.local-account-create.v1\x00" + operation + "\x00" + username + "\x00"))
	mac.Write(password)
	proof := mac.Sum(nil)
	defer clear(proof)
	if err := s.accounts.ReserveManagedLocalAccount(ctx, op, username, proof); err != nil {
		return postgres.ManagedLocalAccount{}, err
	}
	identity, err := s.provider.ProvisionAccount(ctx, username, operation, password)
	if err != nil {
		return postgres.ManagedLocalAccount{}, err
	}
	id, err := uuid.Parse(identity)
	if err != nil {
		return postgres.ManagedLocalAccount{}, oryauth.ErrNativeReset
	}
	return s.accounts.RecordManagedLocalAccount(ctx, id, username)
}

func (s localAccountConsole) setEnabled(ctx context.Context, username, operation string, expected uint64, enabled bool) (postgres.ManagedLocalAccount, error) {
	id, err := accountOperationID(username, operation)
	if err != nil || expected == 0 {
		return postgres.ManagedLocalAccount{}, postgres.ErrInvalid
	}
	account, err := s.manageTarget(ctx, username)
	if err != nil {
		return postgres.ManagedLocalAccount{}, err
	}
	if completed, found, err := s.accounts.ReadManagedAccessOperation(ctx, id, account, expected, enabled); found || err != nil {
		return completed, err
	}
	if expected != account.CredentialVersion || account.State == grantadmin.MemberAccountPending {
		return postgres.ManagedLocalAccount{}, postgres.ErrLocalAccountConflict
	}
	if !enabled && account.State == grantadmin.MemberAccountActive {
		if err := s.canCloseAccount(ctx, account.IdentityID); err != nil {
			return postgres.ManagedLocalAccount{}, err
		}
	}
	return s.accounts.SetManagedLocalAccountEnabled(ctx, id, username, expected, enabled)
}

func (s localAccountConsole) reset(ctx context.Context, username, operation string, password []byte) (postgres.ManagedLocalAccount, error) {
	id, err := accountOperationID(username, operation)
	if err != nil || !oryauth.ValidNewLocalPassword(password) {
		return postgres.ManagedLocalAccount{}, postgres.ErrInvalid
	}
	if s.provider == nil {
		return postgres.ManagedLocalAccount{}, errAccountCredentialUnavailable
	}
	account, err := s.manageTarget(ctx, username)
	if err != nil {
		return postgres.ManagedLocalAccount{}, err
	}
	if account.State == grantadmin.MemberAccountDisabled {
		return postgres.ManagedLocalAccount{}, postgres.ErrLocalAccountConflict
	}
	if account.State == grantadmin.MemberAccountActive {
		if err := s.canCloseAccount(ctx, account.IdentityID); err != nil {
			return postgres.ManagedLocalAccount{}, err
		}
	}
	if err := localreset.Run(ctx, s.accounts, s.provider, id, account.IdentityID, uuid.Nil, s.key, password); err != nil {
		return postgres.ManagedLocalAccount{}, err
	}
	return s.accounts.ManagedLocalAccount(ctx, username)
}

func (s localAccountConsole) manageTarget(ctx context.Context, username string) (postgres.ManagedLocalAccount, error) {
	account, err := s.accounts.ManagedLocalAccount(ctx, username)
	if err == nil && account.IdentityID == s.owner {
		return postgres.ManagedLocalAccount{}, controller.ErrForbidden
	}
	return account, err
}

// canCloseAccount checks current grants for affected tenants only. Grant
// publication and account closure share the access administration admission.
func (s localAccountConsole) canCloseAccount(ctx context.Context, identity uuid.UUID) error {
	actor, err := oryauth.LocalPrincipalID(s.namespace, identity.String())
	if err != nil {
		return err
	}
	tenants, err := s.grants.AccountAdministratorTenants(ctx, actor)
	if err != nil {
		return err
	}
	for _, tenant := range tenants {
		observed, epoch, err := s.facts.ReadFence(ctx, tenant)
		if err != nil {
			return err
		}
		pins, err := controller.CheckActiveAuthFence(observed, epoch)
		if err != nil {
			return err
		}
		commit, read, err := s.facts.ReadSnapshot(ctx, pins)
		if err != nil {
			return err
		}
		snapshot, err := authorizer.DescribeSnapshot(observed.Fence.Snapshot.PGRevision, commit, read)
		if err != nil || snapshot != observed.Fence.Snapshot || commit.Tenant != tenant {
			return grantadmin.ErrUnknown
		}
		var losingAdmin bool
		var alternatives []string
		for _, grant := range commit.Grants {
			if grant.Resource != tenant || grant.Operation != domain.AuthOperationTenantManage {
				continue
			}
			if grant.Actor == actor {
				losingAdmin = true
			} else {
				alternatives = append(alternatives, grant.Actor)
			}
		}
		if !losingAdmin {
			continue
		}
		accounts, err := s.grants.ReadLocalMemberAccounts(ctx, s.namespace, alternatives)
		if err != nil {
			return err
		}
		for _, account := range accounts {
			if account.State == grantadmin.MemberAccountActive {
				losingAdmin = false
				break
			}
		}
		if losingAdmin {
			return grantadmin.ErrLastAdministrator
		}
	}
	return nil
}

func (s localAccountConsole) accountResult(ctx khttp.Context, account postgres.ManagedLocalAccount, err error) error {
	if err != nil {
		return localAccountError(err)
	}
	message, err := s.accountMessage(account)
	if err != nil {
		return localAccountError(err)
	}
	return ctx.Result(http.StatusOK, &v1.LocalAccountResponse{Account: message})
}

func (s localAccountConsole) accountMessage(account postgres.ManagedLocalAccount) (*v1.LocalAccount, error) {
	actor, err := oryauth.LocalPrincipalID(s.namespace, account.IdentityID.String())
	if err != nil {
		return nil, err
	}
	return &v1.LocalAccount{ActorId: actor, Username: account.Username, State: account.State,
		CredentialVersion: account.CredentialVersion, InstallationOwner: account.IdentityID == s.owner}, nil
}

func readLocalAccountRequest(ctx khttp.Context, message proto.Message) (map[string]json.RawMessage, error) {
	const bodyLimit = 4 << 10
	r := ctx.Request()
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.ContentLength > bodyLimit || r.Header.Get("Content-Encoding") != "" {
		return nil, postgres.ErrInvalid
	}
	control := http.NewResponseController(ctx.Response())
	if err := control.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, postgres.ErrInvalid
	}
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > bodyLimit || protojson.Unmarshal(raw, message) != nil {
		return nil, postgres.ErrInvalid
	}
	var fields map[string]json.RawMessage
	if _, checkFields := message.(*v1.SetLocalAccountEnabledRequest); checkFields && json.Unmarshal(raw, &fields) != nil {
		return nil, postgres.ErrInvalid
	}
	return fields, nil
}

func accountOperationID(username, raw string) (uuid.UUID, error) {
	id, err := uuid.Parse(raw)
	if !oryauth.ValidLocalAccountName(username) || err != nil || id == uuid.Nil || id.String() != raw {
		return uuid.Nil, postgres.ErrInvalid
	}
	return id, nil
}

func localAccountError(err error) error {
	switch {
	case errors.Is(err, postgres.ErrInvalid), errors.Is(err, localreset.ErrInvalid), errors.Is(err, oryauth.ErrAccountProvisionRejected), errors.Is(err, oryauth.ErrNativeResetPassword):
		return kerrors.BadRequest("ACCOUNT_INPUT_REJECTED", "The account name or password was rejected")
	case errors.Is(err, controller.ErrForbidden):
		return kerrors.Forbidden("PERMISSION_DENIED", "Installation owner access is required")
	case errors.Is(err, postgres.ErrLocalAccountNotFound):
		return kerrors.NotFound("ACCOUNT_NOT_FOUND", "Local account not found")
	case errors.Is(err, grantadmin.ErrLastAdministrator):
		return kerrors.Conflict("LAST_ADMINISTRATOR", "A tenant requires this active administrator")
	case errors.Is(err, postgres.ErrLocalAccountConflict), errors.Is(err, localreset.ErrConflict), errors.Is(err, oryauth.ErrAccountProvisionConflict):
		return kerrors.Conflict("ACCOUNT_CHANGE_CONFLICT", "Account state or operation has changed")
	case errors.Is(err, errAccountCredentialUnavailable):
		return kerrors.ServiceUnavailable("CREDENTIAL_OPERATIONS_UNAVAILABLE", "Account credential administration is not configured")
	case errors.Is(err, localreset.ErrPending):
		return kerrors.ServiceUnavailable("ACCOUNT_RESET_PENDING", "The result is unresolved and account access is temporarily closed")
	default:
		return kerrors.ServiceUnavailable("ACCOUNT_CHANGE_UNAVAILABLE", "Account service or the change outcome is unavailable")
	}
}
