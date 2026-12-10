package etcd

import "time"

// DefaultWriteTimeout bounds every authority read and intent write issued
// through a WriterFence. A configured deployment overrides it from serve.
const DefaultWriteTimeout = 2 * time.Second

// Timeouts carries the bounded wait for authority operations. The zero value
// selects DefaultWriteTimeout so isolated fixtures keep the documented bound.
type Timeouts struct {
	Write time.Duration
}

func (t Timeouts) write() time.Duration {
	if t.Write <= 0 {
		return DefaultWriteTimeout
	}
	return t.Write
}
