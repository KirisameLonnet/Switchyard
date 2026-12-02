package nativeimport

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const (
	sourceLifetime = 90 * time.Second
	jobLifetime    = 3 * time.Minute
	claimLifetime  = 30 * time.Second
	maxJobs        = 128
	maxNodes       = 1024
)

var (
	errInvalid            = errors.New("invalid native import")
	errUnavailable        = errors.New("native import source or job unavailable")
	errNotFound           = errors.New("native import job not found")
	errStale              = errors.New("native import mappings or draft changed")
	errMappingUnavailable = errors.New("no authorized mapping for the native import")
)

type nodeAvailability struct {
	at      time.Time
	formats []string
}

type browserJob struct {
	scope            domain.NodeRecoveryScope
	actor, resource  string
	fence            domain.AuthFencePreconditions
	task             compiler.NativeImportTask
	started          time.Time
	expectedRevision *uint64
	base             []byte
	replaceRuleIDs   []string
	claimedBy        string
	claimedAt        time.Time
	result           *compiler.NativeImportResult
	resultDigest     string
}

// Broker keeps read-only requests and examined results briefly. Production
// replicas share the same time-limited store.
type Broker struct {
	mu    sync.Mutex
	nodes map[domain.NodeRecoveryScope]nodeAvailability
	jobs  map[string]browserJob
	store BrokerStore
}

func NewBroker() *Broker {
	return &Broker{nodes: make(map[domain.NodeRecoveryScope]nodeAvailability), jobs: make(map[string]browserJob)}
}

func (b *Broker) sources(scope domain.NodeRecoveryScope) ([]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	node, found := b.nodes[scope]
	if !found || time.Since(node.at) >= sourceLifetime {
		return nil, false
	}
	return slices.Clone(node.formats), true
}

func (b *Broker) enqueue(job browserJob) (browserJob, error) {
	job, err := prepareBrowserJob(job)
	if err != nil {
		return browserJob{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	node, found := b.nodes[job.scope]
	if !found || job.started.Sub(node.at) >= sourceLifetime || !slices.Contains(node.formats, job.task.Catalog.Format) {
		return browserJob{}, errUnavailable
	}
	pending := 0
	for id, existing := range b.jobs {
		if job.started.Sub(existing.started) >= jobLifetime {
			delete(b.jobs, id)
		} else if existing.actor == job.actor && existing.scope == job.scope && existing.result == nil {
			pending++
		}
	}
	if pending >= 4 || len(b.jobs) >= maxJobs {
		return browserJob{}, errUnavailable
	}
	b.jobs[job.task.ID] = job
	return job, nil
}

func prepareBrowserJob(job browserJob) (browserJob, error) {
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return browserJob{}, errUnavailable
	}
	job.task.ID, job.started = hex.EncodeToString(id[:]), time.Now()
	if !job.task.Valid() {
		return browserJob{}, errInvalid
	}
	encoded, _ := json.Marshal(job.task)
	if len(encoded) > compiler.MaxNativeImportTransferBytes {
		return browserJob{}, errInvalid
	}
	return job, nil
}

func (b *Broker) lookup(tenant, actor, id string) (browserJob, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	job, found := b.jobs[id]
	if !found || job.scope.TenantID != tenant || job.actor != actor {
		return browserJob{}, errNotFound
	}
	return job, nil
}

func (b *Broker) claim(scope domain.NodeRecoveryScope, certificate string, formats []string) ([]byte, error) {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, node := range b.nodes {
		if now.Sub(node.at) >= sourceLifetime {
			delete(b.nodes, key)
		}
	}
	if len(b.nodes) >= maxNodes {
		if _, exists := b.nodes[scope]; !exists {
			return nil, errUnavailable
		}
	}
	b.nodes[scope] = nodeAvailability{at: now, formats: formats}
	var next browserJob
	for _, job := range b.jobs {
		if job.scope != scope || job.result != nil || now.Sub(job.started) >= jobLifetime || !slices.Contains(formats, job.task.Catalog.Format) ||
			job.claimedBy != "" && job.claimedBy != certificate && now.Sub(job.claimedAt) < claimLifetime {
			continue
		}
		if next.task.ID == "" || job.started.Before(next.started) {
			next = job
		}
	}
	if next.task.ID == "" {
		return nil, nil
	}
	next.claimedBy, next.claimedAt = certificate, now
	b.jobs[next.task.ID] = next
	return json.Marshal(next.task)
}

func (b *Broker) report(scope domain.NodeRecoveryScope, certificate string, result compiler.NativeImportResult, encoded []byte) error {
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return errInvalid
	}
	digest := shaDigest(encoded)
	b.mu.Lock()
	defer b.mu.Unlock()
	job, found := b.jobs[result.ID]
	if !found || job.scope != scope || job.claimedBy != certificate || time.Since(job.started) >= jobLifetime {
		return errNotFound
	}
	if job.result != nil {
		if job.resultDigest == digest {
			return nil
		}
		return errStale
	}
	if !compiler.ValidateNativeImportResult(job.task, result) {
		return errInvalid
	}
	job.result, job.resultDigest = &result, digest
	b.jobs[result.ID] = job
	return nil
}
