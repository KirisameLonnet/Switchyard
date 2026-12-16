package sitereplication

import (
	"context"
	"sort"
	"sync"
)

// memStore is an in-memory Store with etcd's revision semantics.
type memStore struct {
	mu        sync.Mutex
	rev       int64
	obj       map[string]memObj
	meta      map[string]memMeta
	conflicts map[string]memConflict
	watchers  []chan WatchEvent
	failNext  bool
}

type memObj struct {
	value  []byte
	modRev int64
}
type memMeta struct {
	m   Meta
	rev int64
}
type memConflict struct {
	c   Conflict
	rev int64
}

func newMemStore() *memStore {
	return &memStore{obj: map[string]memObj{}, meta: map[string]memMeta{}, conflicts: map[string]memConflict{}}
}

// Put and Delete are the application's own writes.
func (s *memStore) Put(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putLocked(key, []byte(value))
}

func (s *memStore) Delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteLocked(key)
}

func (s *memStore) putLocked(key string, value []byte) {
	s.rev++
	s.obj[key] = memObj{value: append([]byte(nil), value...), modRev: s.rev}
	s.notify(key)
}

func (s *memStore) deleteLocked(key string) {
	s.rev++
	delete(s.obj, key)
	s.notify(key)
}

func (s *memStore) notify(key string) {
	for _, w := range s.watchers {
		select {
		case w <- WatchEvent{Key: key, Revision: s.rev}:
		default:
		}
	}
}

func (s *memStore) Value(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.obj[key]
	return string(o.value), ok
}

func (s *memStore) MetaOf(key string) (Meta, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.meta[key]
	return m.m, ok
}

func (s *memStore) snapshotLocked(key string) Snapshot {
	var snap Snapshot
	if o, ok := s.obj[key]; ok {
		snap.Exists, snap.Value, snap.ModRev = true, append([]byte(nil), o.value...), o.modRev
	}
	if m, ok := s.meta[key]; ok {
		cp := m.m
		cp.VV = m.m.VV.Clone()
		snap.Meta, snap.MetaRev = &cp, m.rev
	}
	if c, ok := s.conflicts[key]; ok {
		cp := c.c
		snap.Conflict, snap.ConflictRev = &cp, c.rev
	}
	return snap
}

func (s *memStore) unchangedLocked(key string, from Snapshot) bool {
	cur := s.snapshotLocked(key)
	return cur.Exists == from.Exists && cur.ModRev == from.ModRev && cur.MetaRev == from.MetaRev && cur.ConflictRev == from.ConflictRev
}

func (s *memStore) Load(_ context.Context, key string) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked(key), nil
}

func (s *memStore) SaveMeta(_ context.Context, key string, from Snapshot, m Meta) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedLocked(key, from) {
		return false, nil
	}
	s.rev++
	s.meta[key] = memMeta{m: m, rev: s.rev}
	return true, nil
}

func (s *memStore) DropMeta(_ context.Context, key string, from Snapshot) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedLocked(key, from) {
		return false, nil
	}
	delete(s.meta, key)
	return true, nil
}

func (s *memStore) ApplyRemote(_ context.Context, key string, from Snapshot, e Entry, m Meta, write bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedLocked(key, from) {
		return false, nil
	}
	if write {
		if e.Tombstone {
			s.deleteLocked(key)
		} else {
			s.putLocked(key, e.Value)
		}
	}
	s.rev++
	s.meta[key] = memMeta{m: m, rev: s.rev}
	delete(s.conflicts, key)
	return true, nil
}

func (s *memStore) SaveConflict(_ context.Context, key string, from Snapshot, c Conflict) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedLocked(key, from) {
		return false, nil
	}
	s.rev++
	s.conflicts[key] = memConflict{c: c, rev: s.rev}
	return true, nil
}

func (s *memStore) ResolveLocal(_ context.Context, key string, from Snapshot, value []byte, tombstone bool, m Meta, write bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unchangedLocked(key, from) {
		return false, nil
	}
	if write {
		if tombstone {
			s.deleteLocked(key)
		} else {
			s.putLocked(key, value)
		}
	}
	s.rev++
	s.meta[key] = memMeta{m: m, rev: s.rev}
	delete(s.conflicts, key)
	return true, nil
}

func (s *memStore) ListConflicts(context.Context) ([]Conflict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Conflict
	for _, c := range s.conflicts {
		out = append(out, c.c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *memStore) ListMeta(context.Context) (map[string]Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Meta{}
	for k, m := range s.meta {
		out[k] = m.m
	}
	return out, nil
}

func (s *memStore) ListObjects(_ context.Context, include func(string) bool) ([]string, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for k := range s.obj {
		if include(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, s.rev, nil
}

func (s *memStore) Watch(ctx context.Context, _ int64) <-chan WatchEvent {
	ch := make(chan WatchEvent, 1024)
	s.mu.Lock()
	s.watchers = append(s.watchers, ch)
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, w := range s.watchers {
			if w == ch {
				s.watchers = append(s.watchers[:i], s.watchers[i+1:]...)
				break
			}
		}
		close(ch)
	}()
	return ch
}
