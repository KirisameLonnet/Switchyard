// Test-only helper. It is never installed or wired into the product.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const limit = 128 << 10

var asset = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var identityID = regexp.MustCompile(`^[a-f0-9-]{36}$`)
var relayLifetime = 30 * time.Second

func main() {
	log.SetOutput(io.Discard)
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "bridge":
		err = bridge("/bridge/ory.sock", "127.0.0.1:4433", isolated(), 0600)
	case "bridge-control":
		err = bridge("/bridge/control.sock", "127.0.0.1:8443", isolated(), controlSocketMode())
	case "bridge-routed-control":
		err = bridge("/bridge/control.sock", "127.0.0.1:8443", isolatedRoutedWork(), controlSocketMode())
	case "bridge-personal":
		err = bridgePersonal()
	case "bridge-mesh":
		relayLifetime = 3 * time.Minute
		err = bridgePersonal()
	case "relay-control":
		err = relayControl()
	case "relay-debug":
		if os.Getenv("SWITCHYARD_CONSOLE_DEBUG") != "1" || os.Getuid() == 0 {
			err = errors.New("debug relay requires explicit local opt-in")
		} else {
			ip := net.ParseIP(os.Getenv("SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP"))
			if ip == nil || ip.To4() == nil {
				err = errors.New("debug relay requires an IPv4 listen address")
			} else {
				port := os.Getenv("SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT")
				if port == "" {
					port = "8443"
				}
				n, e := strconv.Atoi(port)
				if e != nil || n < 1024 || n > 65535 {
					err = errors.New("debug port")
				} else {
					err = relayControlSocket(net.JoinHostPort(ip.String(), port))
				}
			}
		}
	case "proxy":
		err = proxy()
	case "bootstrap":
		err = bootstrap()
	case "health":
		err = health()
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolated browser helper failed")
		os.Exit(1)
	}
}

func bridgePersonal() error {
	var targets map[string]string
	if !isolated() || json.Unmarshal([]byte(os.Getenv("TEST_PERSONAL_PORTS")), &targets) != nil || len(targets) != 4 {
		return errors.New("personal bridge configuration")
	}
	failures := make(chan error, 4)
	for name, target := range targets {
		if name != "inventory" && name != "intent" && name != "recovery" && name != "work" {
			return errors.New("personal bridge name")
		}
		host, port, err := net.SplitHostPort(target)
		n, e := strconv.Atoi(port)
		if err != nil || host != "127.0.0.1" || e != nil || n < 1024 || n > 65535 {
			return errors.New("personal bridge target")
		}
		go func(name, target string) {
			failures <- bridge("/bridge/"+name+".sock", target, true, controlSocketMode())
		}(name, target)
	}
	return <-failures
}
func isolated() bool {
	ifaces, e := net.Interfaces()
	if e != nil || len(ifaces) != 1 || ifaces[0].Flags&net.FlagLoopback == 0 {
		return false
	}
	return true
}
func isolatedRoutedWork() bool {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 5 {
		return false
	}
	remaining := map[string]bool{"lo": true, "lan": true, "chosen": true, "fallback": true, "work-control": true}
	for _, link := range interfaces {
		if !remaining[link.Name] || (link.Flags&net.FlagLoopback != 0) != (link.Name == "lo") {
			return false
		}
		delete(remaining, link.Name)
	}
	return true
}

func controlSocketMode() os.FileMode {
	if os.Getenv("TEST_BRIDGE_GROUP") == "1" {
		return 0660
	}
	return 0600
}

func bridge(socket, target string, isolated bool, mode os.FileMode) error {
	if !isolated {
		return errors.New("network")
	}
	if os.Getuid() == 0 {
		return errors.New("uid")
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chmod(socket, mode); err != nil {
		return err
	}
	return relay(l, "tcp", target)
}

func relayControl() error {
	if !isolated() {
		return errors.New("network")
	}
	return relayControlSocket("127.0.0.1:8443")
}

func relayControlSocket(listen string) error {
	socket := os.Getenv("TEST_BRIDGE_SOCKET")
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != controlSocketMode() {
		return errors.New("isolated control socket")
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer l.Close()
	return relay(l, "unix", socket)
}

func relay(l net.Listener, network, address string) error {
	sem := make(chan struct{}, 16)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(relayLifetime))
				upstream, e := net.DialTimeout(network, address, 2*time.Second)
				if e != nil {
					return
				}
				defer upstream.Close()
				_ = upstream.SetDeadline(time.Now().Add(relayLifetime))
				done := make(chan struct{}, 1)
				go func() {
					_, _ = io.Copy(upstream, c)
					if x, ok := upstream.(interface{ CloseWrite() error }); ok {
						_ = x.CloseWrite()
					}
					done <- struct{}{}
				}()
				_, _ = io.Copy(c, upstream)
				<-done
			}()
		default:
			_ = c.Close()
		}
	}
}
func proxy() error {
	if !isolated() {
		return errors.New("network")
	}
	socket, certPath, keyPath, assets := os.Getenv("TEST_BRIDGE_SOCKET"), os.Getenv("TEST_CERT"), os.Getenv("TEST_KEY"), os.Getenv("TEST_ASSETS")
	if socket == "" || certPath == "" || keyPath == "" || assets == "" {
		return errors.New("config")
	}
	ca, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("ca")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "127.0.0.1"}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxConnsPerHost: 16}
	target, _ := url.Parse("https://127.0.0.1:4433")
	p := httputil.NewSingleHostReverseProxy(target)
	p.Transport = transport
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}
	p.ModifyResponse = func(r *http.Response) error {
		if loc := r.Header.Get("Location"); loc != "" {
			u, e := url.Parse(loc)
			if e != nil || u.User != nil || u.Fragment != "" || strings.Contains(loc, "\\") || (!u.IsAbs() && (!strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//"))) || (u.IsAbs() && (u.Scheme != "https" || u.Host != "127.0.0.1:4433")) {
				return errors.New("redirect")
			}
		}
		data, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if e != nil || len(data) > limit {
			return errors.New("body")
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		r.Header.Set("Content-Length", fmt.Sprint(len(data)))
		return nil
	}
	allowed := map[string]string{"/self-service/login/browser": "GET", "/self-service/login/flows": "GET", "/self-service/login": "POST", "/sessions/whoami": "GET", "/self-service/logout/browser": "GET", "/self-service/logout": "GET"}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "127.0.0.1:4433" {
			http.Error(w, "bad host", 400)
			return
		}
		if method, ok := allowed[r.URL.Path]; ok {
			if r.Method != method {
				http.Error(w, "method", 405)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			p.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" {
			http.Error(w, "method", 405)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "login" || name == "policies" {
			name = "index.html"
		}
		if !asset.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(assets, name))
	})
	srv := http.Server{Addr: "127.0.0.1:4433", Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return srv.ListenAndServeTLS(certPath, keyPath)
}
func health() error {
	if !isolated() || os.Getuid() == 0 {
		return errors.New("isolation")
	}
	ca, e := os.ReadFile("/switchyard-browser-ca.pem")
	if e != nil {
		return e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("ca")
	}
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}}
	r, e := c.Get("https://127.0.0.1:4433/health/ready")
	if e != nil {
		return e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return errors.New("health")
	}
	return nil
}
func bootstrap() error {
	marker := os.Getenv("SWITCHYARD_ORY_MARKER")
	if !regexp.MustCompile(`^[0-9a-f]{48}$`).MatchString(marker) {
		return errors.New("marker")
	}
	fi, err := os.Stat("/switchyard-browser-marker")
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return errors.New("marker")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return errors.New("marker")
	}
	actual, err := os.ReadFile("/switchyard-browser-marker")
	if err != nil || string(actual) != marker {
		return errors.New("marker")
	}
	if !isolated() {
		return errors.New("network")
	}
	pid, e := os.ReadFile("/proc/1/comm")
	if e != nil || strings.TrimSpace(string(pid)) != "postgres" {
		return errors.New("container")
	}
	if _, e = os.Stat("/.dockerenv"); e != nil {
		return e
	}
	if os.Getuid() == 0 {
		return errors.New("uid")
	}
	password, err := os.ReadFile("/switchyard-browser-password")
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{48}$`).Match(password) {
		return errors.New("password")
	}
	payload, _ := json.Marshal(map[string]any{"schema_id": "default", "traits": map[string]any{"username": "local-test-user"}, "credentials": map[string]any{"password": map[string]any{"config": map[string]any{"password": string(password)}}}})
	c := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := c.Post("http://127.0.0.1:4434/admin/identities", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 {
		return errors.New("status")
	}
	var v struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(&v) != nil || !identityID.MatchString(v.ID) {
		return errors.New("identity")
	}
	fmt.Println(v.ID)
	return nil
}
