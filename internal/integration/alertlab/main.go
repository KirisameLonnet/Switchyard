// alertlab is the test harness for alert delivery (icsm-1394 / icsm-1420). It
// has two roles. "exporter" serves the real internal/observability registry for
// Prometheus to scrape and fires each event class by calling the same emitting
// functions the product calls; the backup gauges, which a node_exporter textfile
// supplies in production, are published here under their production names.
// "receiver" is the test sink Alertmanager's webhook posts to; it logs every
// delivery with a wall-clock time. Nothing here carries a credential: the
// webhook address is passed in a file the harness script creates.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"switchyard/internal/domain"
	"switchyard/internal/observability"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: alertlab exporter|receiver [--listen A] [--control A] [--log FILE]")
		os.Exit(2)
	}
	flags := map[string]string{}
	for i := 2; i+1 < len(os.Args); i += 2 {
		flags[strings.TrimPrefix(os.Args[i], "--")] = os.Args[i+1]
	}
	var err error
	switch os.Args[1] {
	case "exporter":
		err = exporter(flags["listen"], flags["control"], flags["log"])
	case "receiver":
		err = receiver(flags["listen"], flags["log"])
	default:
		err = fmt.Errorf("unknown role %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "alertlab:", err)
		os.Exit(1)
	}
}

type logger struct {
	mu sync.Mutex
	f  *os.File
}

func (l *logger) write(v any) {
	raw, _ := json.Marshal(v)
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.f.Write(append(raw, '\n'))
}

func openLog(path string) (*logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	return &logger{f: f}, err
}

var (
	backupSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "switchyard_backup_success"}, []string{"target", "site"})
	backupOffsite = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "switchyard_backup_offsite_success"}, []string{"target", "site"})
	backupLast    = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "switchyard_backup_last_success_timestamp_seconds"}, []string{"target", "site"})
)

const tenant, site = "tenant-a", "site-a"

// healthy puts every monitored signal in its normal state.
func healthy() {
	observability.SiteReplication(true, 0)
	observability.ObserveEgressHealth(tenant, domain.EgressHealthState{EgressID: "egress-a", Phase: domain.EgressHealthHealthy, ChangedAt: time.Now()})
	observability.CertificateExpiry("serve_tls", "serve.example", time.Now().Add(365*24*time.Hour))
	backupSuccess.WithLabelValues("intent", site).Set(1)
	backupOffsite.WithLabelValues("intent", site).Set(1)
	backupLast.WithLabelValues("intent", site).Set(float64(time.Now().Unix()))
}

// triggers fires one event class through the product's own emitting code.
var triggers = map[string]func(){
	"egress-fault": func() {
		observability.ObserveEgressHealth(tenant, domain.EgressHealthState{EgressID: "egress-a", Phase: domain.EgressHealthDown, ChangedAt: time.Now()})
	},
	"egress-switch":           func() { observability.ObserveEgressSwitch(tenant, "egress-a", "egress-a", "egress-b") },
	"external-conflict":       func() { observability.Event("agent", "external_conflict") },
	"cert-expiring":           func() { observability.CertificateExpiry("serve_tls", "serve.example", time.Now().Add(7*24*time.Hour)) },
	"peer-site-lost":          func() { observability.SiteReplication(false, 0) },
	"replication-interrupted": func() { observability.Event("site_replication", "replication_interrupted") },
	"intent-conflict":         func() { observability.SiteReplication(true, 1) },
	"account-conflict":        func() { observability.Event("account-replication", "conflict") },
	"account-interrupted":     func() { observability.Event("account-replication", "interrupted") },
	"backup-failed":           func() { backupSuccess.WithLabelValues("intent", site).Set(0) },
}

func exporter(listen, control, logPath string) error {
	log, err := openLog(logPath)
	if err != nil {
		return err
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(backupSuccess, backupOffsite, backupLast)
	healthy()
	metrics := http.NewServeMux()
	metrics.Handle("/metrics", promhttp.HandlerFor(prometheus.Gatherers{reg, observability.Gatherer()}, promhttp.HandlerOpts{}))
	go func() { _ = http.ListenAndServe(listen, metrics) }()
	ctl := http.NewServeMux()
	ctl.HandleFunc("/trigger/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/trigger/")
		fire, ok := triggers[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		at := time.Now()
		fire()
		log.write(map[string]any{"event": "trigger", "category": name, "unixNano": at.UnixNano()})
		fmt.Fprintf(w, "%d\n", at.UnixNano())
	})
	ctl.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		healthy()
		log.write(map[string]any{"event": "reset", "unixNano": time.Now().UnixNano()})
	})
	return http.ListenAndServe(control, ctl)
}

func receiver(listen, logPath string) error {
	log, err := openLog(logPath)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		at := time.Now()
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var body struct {
			Status string `json:"status"`
			Alerts []struct {
				Status string            `json:"status"`
				Labels map[string]string `json:"labels"`
			} `json:"alerts"`
		}
		_ = json.Unmarshal(raw, &body)
		for _, a := range body.Alerts {
			log.write(map[string]any{"event": "delivery", "status": a.Status, "alertname": a.Labels["alertname"], "unixNano": at.UnixNano()})
		}
		w.WriteHeader(http.StatusOK)
	})
	return http.ListenAndServe(listen, mux)
}
