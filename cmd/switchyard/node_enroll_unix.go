//go:build linux || freebsd

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/service/nodeenrollment"
)

const (
	nodeEnrollmentFile = "identity.json"
)

func defaultEnrollmentDirectory() string {
	if runtime.GOOS == "freebsd" {
		return "/conf/switchyard-node"
	}
	return "/etc/switchyard-node"
}

type localEnrollmentState struct {
	Controller        string          `json:"controller"`
	Tenant            string          `json:"tenant"`
	Enrollment        string          `json:"enrollment"`
	Platform          string          `json:"platform"`
	CAPEM             string          `json:"caPem,omitempty"`
	ClientInterfaces  []string        `json:"clientInterfaces,omitempty"`
	TLSPrivateKey     []byte          `json:"tlsPrivateKey"`
	CSR               []byte          `json:"csr"`
	ReceiptPrivateKey []byte          `json:"receiptPrivateKey"`
	Credential        json.RawMessage `json:"credential,omitempty"`
	NextTLSPrivateKey []byte          `json:"nextTlsPrivateKey,omitempty"`
	NextCSR           []byte          `json:"nextCsr,omitempty"`
}

func runNodeEnroll(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	controller := flags.String("controller", "", "")
	tenant := flags.String("tenant", "", "")
	id := flags.String("enrollment", "", "")
	platform := flags.String("platform", "", "")
	ca := flags.String("ca-file", "", "")
	dir := flags.String("state-dir", defaultEnrollmentDirectory(), "")
	supervise := flags.Bool("supervise", false, "")
	var interfaces []string
	flags.Func("client-interface", "", func(value string) error {
		if value == "" || len(value) > 128 || strings.TrimSpace(value) != value || len(interfaces) >= 128 {
			return errors.New("invalid client interface")
		}
		interfaces = append(interfaces, value)
		return nil
	})
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-enroll --controller HTTPS_ORIGIN --tenant TENANT --enrollment ID --platform PLATFORM")
	}
	u, err := enrollmentOrigin(*controller)
	if err != nil || !(domain.InventoryCatalogQuery{TenantID: *tenant, Kind: domain.InventoryCatalogNodes}).Valid() || !domain.ValidNodeEnrollmentID(*id) {
		return domain.ErrNodeEnrollmentInvalid
	}
	if _, err := nodeEnrollmentPlatform(*platform); err != nil {
		return err
	}
	var service *enrollmentSupervisor
	if *supervise {
		service, err = prepareEnrollmentSupervisor(*dir, *id, *platform)
		if err != nil {
			return err
		}
	}
	unlock, err := lockEnrollmentDirectory(*dir)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	state, err := loadEnrollmentState(*dir)
	if errors.Is(err, os.ErrNotExist) {
		state = localEnrollmentState{Controller: *controller, Tenant: *tenant, Enrollment: *id, Platform: *platform, ClientInterfaces: interfaces}
		if *ca != "" {
			data, err := os.ReadFile(*ca)
			if err != nil || len(data) > 128<<10 {
				return errors.New("controller CA could not be loaded")
			}
			state.CAPEM = string(data)
		}
		state.TLSPrivateKey, state.CSR, err = makeNodeCSR()
		if err != nil {
			return err
		}
		_, state.ReceiptPrivateKey, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := saveEnrollmentState(*dir, state); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if state.Controller != *controller || state.Tenant != *tenant || state.Enrollment != *id || state.Platform != *platform {
		return errors.New("this node directory already belongs to a different enrollment")
	}
	if service != nil {
		if err := service.copyExecutable(); err != nil {
			return fmt.Errorf("install node executable: %w", err)
		}
	}
	if len(state.Credential) == 0 {
		token, err := readEnrollmentCredential()
		if err != nil {
			return err
		}
		if err := state.exchange(ctx, u, token); err != nil {
			return err
		}
		if err := saveEnrollmentState(*dir, state); err != nil {
			return err
		}
	}
	if service != nil {
		if err := service.install(ctx); err != nil {
			return fmt.Errorf("node certificate registered. Start recurring inventory: %w", err)
		}
	}
	if err := state.report(ctx, *dir); err != nil {
		return fmt.Errorf("node certificate registered. Initial inventory: %w", err)
	}
	_, err = fmt.Fprintln(out, "节点已接入，首次只读采集完成。")
	return err
}

func runNodeEnrollmentAgent(args []string) error {
	flags := flag.NewFlagSet("node-enrollment-agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("state-dir", defaultEnrollmentDirectory(), "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return errors.New("usage: switchyard node-enrollment-agent [--state-dir DIRECTORY]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	preparationDone := make(chan struct{})
	routingDone := make(chan struct{})
	go func() {
		defer close(preparationDone)
		runEnrolledPolicyPreparation(ctx, *dir)
	}()
	go func() {
		defer close(routingDone)
		runEnrolledRouteStages(ctx, *dir)
	}()
	defer func() {
		stop()
		<-preparationDone
		<-routingDone
	}()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := reportEnrolledNode(ctx, *dir); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "node inventory:", err)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return nil
}

func reportEnrolledNode(ctx context.Context, directory string) error {
	unlock, err := lockEnrollmentDirectory(directory)
	if err != nil {
		return err
	}
	defer unlock()
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return err
	}
	timeout, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return state.report(timeout, directory)
}

func makeNodeCSR() ([]byte, []byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	return key, csr, err
}

func enrollmentOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, domain.ErrNodeEnrollmentInvalid
	}
	return u, nil
}

func nodeEnrollmentPlatform(value string) (v1.NodeEnrollmentPlatform, error) {
	switch domain.NodeEnrollmentPlatform(value) {
	case domain.NodeEnrollmentLinux:
		if runtime.GOOS == "linux" && checkNodePlatform("node-linux-inventory") == nil {
			return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_LINUX, nil
		}
	case domain.NodeEnrollmentOpenWrt:
		if _, err := os.Stat("/etc/openwrt_release"); runtime.GOOS == "linux" && err == nil {
			return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPENWRT, nil
		}
	case domain.NodeEnrollmentOPNsense:
		if _, err := os.Stat("/usr/local/opnsense"); runtime.GOOS == "freebsd" && err == nil {
			return v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_OPNSENSE, nil
		}
	}
	return 0, errors.New("node platform does not match enrollment request")
}

func readEnrollmentCredential() (string, error) {
	info, err := os.Stdin.Stat()
	if err != nil {
		return "", err
	}
	// Do not store a short-lived credential in shell history or display it on
	// a terminal. A protected pipe is also accepted for initial provisioning.
	terminal := info.Mode()&os.ModeCharDevice != 0
	if terminal {
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = os.Stdin
		if err := cmd.Run(); err != nil {
			return "", errors.New("terminal input is unavailable; supply the enrollment credential over stdin")
		}
		defer func() {
			cmd := exec.Command("stty", "echo")
			cmd.Stdin = os.Stdin
			_ = cmd.Run()
			fmt.Fprintln(os.Stderr)
		}()
		fmt.Fprint(os.Stderr, "粘贴接入凭据并回车：")
	}
	var raw []byte
	var one [1]byte
	for len(raw) <= 128 {
		n, err := os.Stdin.Read(one[:])
		if n > 0 && one[0] == '\n' || err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			return "", errors.New("node enrollment credential could not be read")
		}
		raw = append(raw, one[0])
	}
	defer clear(raw)
	value := strings.TrimSuffix(string(raw), "\r")
	if _, err := domain.NodeEnrollmentCredentialHash(value); err != nil {
		return "", err
	}
	return value, nil
}

func lockEnrollmentDirectory(dir string) (func(), error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, errors.New("node state directory must be absolute")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	state, err := os.Lstat(dir)
	if err != nil || !state.IsDir() || state.Mode().Perm() != 0700 {
		return nil, errors.New("node state directory must be private")
	}
	fd, err := unix.Open(filepath.Join(dir, ".enrollment.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, errors.New("another node enrollment process is using the state directory")
	}
	return func() { _ = unix.Close(fd) }, nil
}

func loadEnrollmentState(dir string) (localEnrollmentState, error) {
	var state localEnrollmentState
	path := filepath.Join(dir, nodeEnrollmentFile)
	if _, err := os.Lstat(path); err != nil {
		return state, err
	}
	if err := readAuthorizeInput(path, &state, 256<<10); err != nil {
		return state, errors.New("private node enrollment state could not be loaded")
	}
	return state, nil
}

// loadEnrollmentCertificate reads the current transport certificate without
// taking the directory lock: the agent replaces identity.json atomically, so a
// reader sees either the previous or the next complete credential.
func loadEnrollmentCertificate(directory string) (tls.Certificate, error) {
	info, err := os.Lstat(directory)
	if err != nil || !filepath.IsAbs(directory) || !info.IsDir() || info.Mode().Perm() != 0700 {
		return tls.Certificate{}, errors.New("node state directory must be absolute and private")
	}
	state, err := loadEnrollmentState(directory)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() {
		clear(state.TLSPrivateKey)
		clear(state.NextTLSPrivateKey)
		clear(state.ReceiptPrivateKey)
	}()
	credential := &v1.NodeCredential{}
	if protojson.Unmarshal(state.Credential, credential) != nil || len(state.TLSPrivateKey) != ed25519.PrivateKeySize {
		return tls.Certificate{}, errors.New("node credential is missing or inconsistent")
	}
	return state.transportCertificate(credential, state.TLSPrivateKey)
}

func saveEnrollmentState(dir string, state localEnrollmentState) error {
	f, err := os.CreateTemp(dir, ".identity-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(state); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, nodeEnrollmentFile)); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func (s *localEnrollmentState) roots() (*x509.CertPool, error) {
	if s.CAPEM == "" {
		return nil, nil // normal local system trust
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.CAPEM)) {
		return nil, errors.New("invalid controller CA")
	}
	return roots, nil
}

func (s *localEnrollmentState) exchange(ctx context.Context, origin *url.URL, token string) error {
	kind, err := nodeEnrollmentPlatform(s.Platform)
	if err != nil || len(s.ReceiptPrivateKey) != ed25519.PrivateKeySize {
		return domain.ErrNodeEnrollmentInvalid
	}
	key := ed25519.PrivateKey(s.ReceiptPrivateKey)
	proof := ed25519.Sign(key, domain.NodeEnrollmentClaimMessage(s.Tenant, s.Enrollment, domain.NodeEnrollmentPlatform(s.Platform), s.CSR))
	body, err := protojson.Marshal(&v1.RedeemNodeEnrollmentRequest{TenantId: s.Tenant, EnrollmentId: s.Enrollment,
		Credential: token, Platform: kind, CsrDer: s.CSR, ReceiptPublicKey: key.Public().(ed25519.PublicKey), ReceiptKeyProof: proof})
	if err != nil {
		return err
	}
	defer clear(body)
	target := *origin
	target.Path = nodeenrollment.RedeemPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	roots, err := s.roots()
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("node enrollment request failed (HTTP %d)", resp.StatusCode)
	}
	const limit = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	credential := &v1.NodeCredential{}
	if err != nil || len(raw) > limit || protojson.Unmarshal(raw, credential) != nil || s.checkCredential(credential, s.TLSPrivateKey) != nil {
		return domain.ErrNodeEnrollmentDenied
	}
	s.Credential = raw
	return nil
}

func (s *localEnrollmentState) checkCredential(credential *v1.NodeCredential, key []byte) error {
	if len(key) != ed25519.PrivateKeySize || credential.GetTenantId() != s.Tenant ||
		credential.GetNodeId() != "node-"+s.Enrollment || credential.GetAuthorityGeneration() == 0 || credential.GetAuthorityId() == "" ||
		credential.GetAuthorityEpoch() == "" || credential.GetInventoryEndpoint() == "" {
		return domain.ErrNodeEnrollmentInvalid
	}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: s.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}, IngressPointID: "node"}
	cert, err := s.transportCertificate(credential, key)
	if err != nil || !scope.Valid() {
		return domain.ErrNodeEnrollmentDenied
	}
	expires, err := time.Parse(time.RFC3339, credential.GetExpiresAt())
	if err != nil || !cert.Leaf.NotAfter.Equal(expires) || !time.Now().Before(expires) {
		return domain.ErrNodeEnrollmentDenied
	}
	return nil
}

func (s *localEnrollmentState) transportCertificate(credential *v1.NodeCredential, key []byte) (tls.Certificate, error) {
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(key))
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(der)
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(raw)
	return tls.X509KeyPair([]byte(credential.GetCertificatePem()), raw)
}

func (s *localEnrollmentState) report(ctx context.Context, directory string) error {
	current := &v1.NodeCredential{}
	if protojson.Unmarshal(s.Credential, current) != nil || s.checkCredential(current, s.TLSPrivateKey) != nil ||
		len(s.ReceiptPrivateKey) != ed25519.PrivateKeySize {
		return errors.New("node credential is missing, expired or inconsistent")
	}
	connection, err := s.connect(current)
	if err != nil {
		return err
	}
	defer func() {
		if connection != nil {
			_ = connection.Close()
		}
	}()
	expires, _ := time.Parse(time.RFC3339, current.GetExpiresAt())
	if len(s.NextCSR) != 0 || time.Until(expires) < 24*time.Hour {
		if err := s.rotate(ctx, directory, connection, current); err != nil {
			return err
		}
		_ = connection.Close()
		connection, err = s.connect(current)
		if err != nil {
			return err
		}
	}
	observationErr := s.publishInventory(ctx, directory, current, v1.NewNodeInventoryServiceClient(connection))
	scope := domain.NodeRecoveryScope{TenantID: s.Tenant, NodeID: current.NodeId, NamespaceID: current.NamespaceId}
	pollNodeNativeImport(ctx, connection, scope, domain.NodeEnrollmentPlatform(s.Platform))
	return observationErr
}

func (s *localEnrollmentState) connect(credential *v1.NodeCredential) (*grpc.ClientConn, error) {
	origin, err := enrollmentOrigin(s.Controller)
	if err != nil {
		return nil, err
	}
	cert, err := s.transportCertificate(credential, s.TLSPrivateKey)
	if err != nil {
		return nil, err
	}
	roots, err := s.roots()
	if err != nil {
		return nil, err
	}
	creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		RootCAs: roots, ServerName: origin.Hostname()})
	return grpc.NewClient("passthrough:///"+credential.GetInventoryEndpoint(), grpc.WithTransportCredentials(creds))
}

func (s *localEnrollmentState) rotate(ctx context.Context, directory string, connection *grpc.ClientConn, current *v1.NodeCredential) error {
	if len(s.NextCSR) == 0 {
		var err error
		s.NextTLSPrivateKey, s.NextCSR, err = makeNodeCSR()
		if err != nil {
			return err
		}
		if err := saveEnrollmentState(directory, *s); err != nil {
			return err
		}
	}
	next, err := v1.NewNodeBootstrapServiceClient(connection).RotateNodeCredential(ctx, &v1.RotateNodeCredentialRequest{CsrDer: s.NextCSR})
	if err != nil {
		return err
	}
	if s.checkCredential(next, s.NextTLSPrivateKey) != nil || next.GetAuthorityId() != current.GetAuthorityId() ||
		next.GetAuthorityEpoch() != current.GetAuthorityEpoch() || next.GetAuthorityGeneration() != current.GetAuthorityGeneration() ||
		next.GetNamespaceId() != current.GetNamespaceId() {
		return domain.ErrNodeEnrollmentDenied
	}
	raw, err := protojson.Marshal(next)
	if err != nil {
		return err
	}
	s.Credential, s.TLSPrivateKey = raw, s.NextTLSPrivateKey
	s.NextTLSPrivateKey, s.NextCSR = nil, nil
	if err := saveEnrollmentState(directory, *s); err != nil {
		return err
	}
	current.Reset()
	return protojson.Unmarshal(raw, current)
}

func (s *localEnrollmentState) publishInventory(ctx context.Context, directory string, credential *v1.NodeCredential, client v1.NodeInventoryServiceClient) error {
	platform, err := nodeEnrollmentPlatform(s.Platform)
	if err != nil {
		return err
	}
	command := "node-" + s.Platform + "-inventory"
	if platform == v1.NodeEnrollmentPlatform_NODE_ENROLLMENT_PLATFORM_LINUX {
		command = "node-linux-inventory"
	}
	raw, err := enrolledInventoryCollectorConfig(directory, platform, encodeEnrollmentCollector(s.ClientInterfaces))
	if err != nil {
		return err
	}
	scope := domain.InventoryObservationScope{NodeRecoveryScope: domain.NodeRecoveryScope{TenantID: s.Tenant, NodeID: credential.GetNodeId(), NamespaceID: credential.GetNamespaceId()}, IngressPointID: "node"}
	source, kind, collect, err := nativeInventoryCollector(command, scope.NodeRecoveryScope, raw)
	if err != nil {
		return err
	}
	reporter := agent.InventoryReporter{JournalDirectory: directory, Scope: scope, Source: domain.InventorySource{Kind: source, NativeKey: "native"},
		AuthorityID: credential.GetAuthorityId(), AuthorityEpoch: credential.GetAuthorityEpoch(), AuthorityGeneration: credential.GetAuthorityGeneration(),
		MinRefreshInterval: 75 * time.Second}
	_, err = reporter.ReportInventory(ctx, ed25519.PrivateKey(s.ReceiptPrivateKey),
		inventoryReportTransport(client, reporter, kind, ed25519.PrivateKey(s.ReceiptPrivateKey)), collect)
	return err
}

func encodeEnrollmentCollector(interfaces []string) []byte {
	config := map[string]any{"clientInterfaces": interfaces, "discoverClients": len(interfaces) == 0}
	if runtime.GOOS == "freebsd" {
		config["expectedJailId"] = 0
	}
	raw, _ := json.Marshal(config)
	return raw
}
