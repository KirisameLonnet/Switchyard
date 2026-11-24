package admininit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

const (
	fixUser = "admin"
	fixPass = "0123456789abcdef"
	fixID   = "00000000-0000-0000-0000-000000000001"
)

var (
	emptyList = step{method: http.MethodGet, contentType: "application/json", body: `[]`}
	oneRecord = step{method: http.MethodGet, contentType: "application/json", body: `[{"id":"` + fixID + `","state":"active","schema_id":"default","traits":{"username":"admin"}}]`}
	createdOK = step{method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"` + fixID + `","state":"active","schema_id":"default","traits":{"username":"admin"}}`}
)

type step struct {
	method      string
	status      int
	contentType string
	body        string
	path        string
}

// newAdminServer runs a scripted admin API. Each step serves one request;
// unexpected requests fail the test. The method, path, query and user
// info are checked against the contract, and the create payload must
// place username, schema and password exactly in their expected fields.
func newAdminServer(t *testing.T, steps []step) *httptest.Server {
	t.Helper()
	call := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { call++ }()
		if call >= len(steps) {
			t.Errorf("unexpected extra request %s %s", r.Method, r.URL.Path)
			http.Error(w, `{"error":{"code":500}}`, http.StatusInternalServerError)
			return
		}
		s := steps[call]
		want := "/admin/identities"
		if s.path != "" {
			want = s.path
		}
		if r.Method != s.method || r.URL.Path != want || r.URL.RawQuery != "" || r.URL.User != nil {
			t.Errorf("unexpected request %d: %s %s query %q", call, r.Method, r.URL.Path, r.URL.RawQuery)
			http.Error(w, `{"error":{"code":500}}`, http.StatusInternalServerError)
			return
		}
		if s.method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			if err != nil || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("create request content invalid: %v %q", err, body)
			}
			var p struct {
				SchemaID string `json:"schema_id"`
				Traits   struct {
					Username string `json:"username"`
				} `json:"traits"`
				Credentials struct {
					Password struct {
						Config struct {
							Password string `json:"password"`
						} `json:"config"`
					} `json:"password"`
				} `json:"credentials"`
			}
			if json.Unmarshal(body, &p) != nil || p.SchemaID != "default" || p.Traits.Username != fixUser || p.Credentials.Password.Config.Password != fixPass || strings.Contains(r.URL.RequestURI(), fixPass) {
				t.Errorf("create payload misplaced: %s %q", body, r.URL.RequestURI())
			}
		}
		if s.contentType != "" {
			w.Header().Set("Content-Type", s.contentType)
		}
		if s.status != 0 {
			w.WriteHeader(s.status)
		}
		_, _ = w.Write([]byte(s.body))
	}))
}

func TestNewRejections(t *testing.T) {
	for _, endpoint := range []string{
		"",
		"http://example.com:4434",
		"ftp://127.0.0.1:4434",
		"http://user@127.0.0.1:4434",
		"http://127.0.0.1:4434/admin",
		"http://127.0.0.1:4434/admin/identities",
		"http://127.0.0.1:4434?x=1",
		"http://127.0.0.1:4434#f",
		"http://10.0.0.1:4434",
		"http://127.0.0.1",
		"http://[::2]:4434",
	} {
		i, err := New(endpoint)
		if err != ErrUnavailable || i != nil {
			t.Fatalf("New(%q) accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:4434", "http://[::1]:4434", "https://127.0.0.1:4434"} {
		if _, err := New(endpoint); err != nil {
			t.Fatalf("New(%q) rejected: %v", endpoint, err)
		}
	}
}

func TestInitializeNilOrCanceled(t *testing.T) {
	if _, err := (&Initializer{}).Initialize(context.Background(), fixUser, fixPass); !errors.Is(err, ErrUnavailable) {
		t.Fatal("zero initializer accepted")
	}
	i, err := New("http://127.0.0.1:4434")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := i.Initialize(ctx, fixUser, fixPass); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context produced %v", err)
	}
}

func TestInitializeInvalidInputStopsBeforeNetwork(t *testing.T) {
	srv := newAdminServer(t, nil)
	defer srv.Close()
	i, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, pass string }{
		{"", fixPass},
		{"ab", fixPass},
		{"Abc", fixPass},
		{"-admin", fixPass},
		{"admin.", fixPass},
		{"ad--min", fixPass},
		{"admin user", fixPass},
		{strings.Repeat("x", 65), fixPass},
		{fixUser, "0123456789abcde"},
		{fixUser, strings.Repeat("x", 73)},
		{fixUser, "0123456789 abcdef"},
		{fixUser, strings.Repeat("ÿ", 20)},
	} {
		if _, err := i.Initialize(context.Background(), tc.user, tc.pass); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("invalid input %q %q produced %v", tc.user, tc.pass, err)
		}
	}
}

func TestInitializeHappyPathAndOneShot(t *testing.T) {
	srv := newAdminServer(t, []step{emptyList, createdOK, oneRecord, oneRecord})
	defer srv.Close()
	i, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	id, err := i.Initialize(context.Background(), fixUser, fixPass)
	if err != nil || id != fixID {
		t.Fatalf("initialization produced %q %v", id, err)
	}
	// One-shot: the very next attempt must fail without another create.
	if _, err := i.Initialize(context.Background(), fixUser, fixPass); !errors.Is(err, ErrAdminExists) {
		t.Fatalf("second initialization produced %v", err)
	}
}

func TestInitializeFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{name: "list-status", steps: []step{{method: http.MethodGet, status: http.StatusNotFound, contentType: "application/json", body: `{}`}}},
		{name: "list-redirect", steps: []step{{method: http.MethodGet, status: http.StatusFound, contentType: "application/json", body: `{}`}}},
		{name: "list-oversized", steps: []step{{method: http.MethodGet, contentType: "application/json", body: `[` + strings.Repeat("x", maxAdminListBytes) + `]`}}},
		{name: "list-bad-json", steps: []step{{method: http.MethodGet, contentType: "application/json", body: `[}`}}},
		{name: "create-status", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusOK, contentType: "application/json", body: createdOK.body}}},
		{name: "create-noncanonical", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"00000000000000000000000000000001","state":"active","schema_id":"default","traits":{"username":"admin"}}`}}},
		{name: "create-inactive", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"` + fixID + `","state":"inactive","schema_id":"default","traits":{"username":"admin"}}`}}},
		{name: "create-wrong-schema", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"` + fixID + `","state":"active","schema_id":"other","traits":{"username":"admin"}}`}}},
		{name: "create-wrong-username", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"` + fixID + `","state":"inactive","schema_id":"default","traits":{"username":"other"}}`}}},
		{name: "create-password-leak", steps: []step{emptyList, {method: http.MethodPost, status: http.StatusCreated, contentType: "application/json", body: `{"id":"` + fixID + `","state":"active","schema_id":"default","traits":{"username":"admin"},"note":"` + fixPass + `"}`}}},
		{name: "verify-two-records", steps: []step{emptyList, createdOK, {method: http.MethodGet, contentType: "application/json", body: `[{"id":"` + fixID + `","state":"active","schema_id":"default","traits":{"username":"admin"}},{"id":"` + fixID + `","state":"active","schema_id":"default","traits":{"username":"admin"}}]`}, {method: http.MethodDelete, path: "/admin/identities/" + fixID, status: http.StatusNoContent}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newAdminServer(t, tc.steps)
			defer srv.Close()
			i, err := New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := i.Initialize(context.Background(), fixUser, fixPass); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s produced %v", tc.name, err)
			}
		})
	}
}

// TestInitializeConcurrentAtMostOneAccount models the real check-then-create
// race against one store: overlapping attempts must still converge with at
// most one account, a failed attempt removes its own account, and restarted
// attempts must not duplicate creation.
func TestInitializeConcurrentAtMostOneAccount(t *testing.T) {
	var (
		mu    sync.Mutex
		table = map[string]record{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			records := make([]record, 0, len(table))
			for _, rec := range table {
				records = append(records, rec)
			}
			body, err := json.Marshal(records)
			if err != nil {
				http.Error(w, `{"error":{"code":500}}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case http.MethodPost:
			var p struct {
				SchemaID string `json:"schema_id"`
				Traits   struct {
					Username string `json:"username"`
				} `json:"traits"`
				Credentials struct {
					Password struct {
						Config struct {
							Password string `json:"password"`
						} `json:"config"`
					} `json:"password"`
				} `json:"credentials"`
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			if err != nil || json.Unmarshal(body, &p) != nil || p.SchemaID != "default" || p.Traits.Username != fixUser || p.Credentials.Password.Config.Password != fixPass {
				http.Error(w, `{"error":{"code":400}}`, http.StatusBadRequest)
				return
			}
			rec := record{ID: uuid.NewString(), State: "active", SchemaID: "default"}
			rec.Traits.Username = p.Traits.Username
			table[rec.ID] = rec
			out, err := json.Marshal(rec)
			if err != nil {
				http.Error(w, `{"error":{"code":500}}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(out)
		case http.MethodDelete:
			delete(table, strings.TrimPrefix(r.URL.Path, "/admin/identities/"))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, `{"error":{"code":500}}`, http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	var attempts, wins atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fixer, err := New(srv.URL)
			if err != nil {
				return
			}
			attempts.Add(1)
			if _, err := fixer.Initialize(context.Background(), fixUser, fixPass); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if attempts.Load() != 8 {
		t.Fatalf("%d attempts ran", attempts.Load())
	}
	if wins.Load() > 1 {
		t.Fatalf("%d concurrent initializations succeeded", wins.Load())
	}
	mu.Lock()
	rest := len(table)
	mu.Unlock()
	if rest > 1 {
		t.Fatalf("store holds %d accounts after concurrent initialization", rest)
	}
	// A restarted attempt after the race must not duplicate creation.
	fixer, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixer.Initialize(context.Background(), fixUser, fixPass); err != nil && !errors.Is(err, ErrAdminExists) && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("restarted attempt produced %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(table) > 1 {
		t.Fatalf("store holds %d accounts after a restarted attempt", len(table))
	}
}
