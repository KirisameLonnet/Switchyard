package main

import (
	"crypto/tls"
	"errors"
	"net/url"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
)

// etcdTimeoutSettings is the optional serve override for bounded etcd waits.
// Zero fields select the documented defaults, so existing configuration files
// keep behaving exactly as before.
type etcdTimeoutSettings struct {
	WriteMilliseconds            int `json:"writeMs,omitempty"`
	DialMilliseconds             int `json:"dialMs,omitempty"`
	KeepAliveTimeMilliseconds    int `json:"keepAliveTimeMs,omitempty"`
	KeepAliveTimeoutMilliseconds int `json:"keepAliveTimeoutMs,omitempty"`
}

// etcdTimeouts is the resolved form. The defaults match the previously
// hardcoded fence and client values.
type etcdTimeouts struct {
	Write            time.Duration
	Dial             time.Duration
	KeepAliveTime    time.Duration
	KeepAliveTimeout time.Duration
}

var defaultETCDTimeouts = etcdTimeouts{
	Write: 2 * time.Second, Dial: 3 * time.Second, KeepAliveTime: 6 * time.Second, KeepAliveTimeout: time.Second,
}

const (
	minEtcdWriteMilliseconds     = 100
	maxEtcdWriteMilliseconds     = 10 * 60 * 1000
	minEtcdDialMilliseconds      = 100
	maxEtcdDialMilliseconds      = 60 * 1000
	minEtcdKeepAliveMilliseconds = 100
	maxEtcdKeepAliveMsBound      = 10 * 60 * 1000
	maxEtcdKeepAliveTimeoutMS    = 60 * 1000
	minEtcdKeepAliveTimeoutMS    = 10
)

func (s *etcdTimeoutSettings) resolve() (etcdTimeouts, error) {
	resolved := defaultETCDTimeouts
	if s == nil {
		return resolved, nil
	}
	bounded := func(name string, value, minimum, maximum int, fallback time.Duration) (time.Duration, error) {
		if value == 0 {
			return fallback, nil
		}
		if value < minimum || value > maximum {
			return 0, errors.New("invalid etcd timeout: " + name)
		}
		return time.Duration(value) * time.Millisecond, nil
	}
	var err error
	if resolved.Write, err = bounded("writeMs", s.WriteMilliseconds, minEtcdWriteMilliseconds, maxEtcdWriteMilliseconds, resolved.Write); err != nil {
		return etcdTimeouts{}, err
	}
	if resolved.Dial, err = bounded("dialMs", s.DialMilliseconds, minEtcdDialMilliseconds, maxEtcdDialMilliseconds, resolved.Dial); err != nil {
		return etcdTimeouts{}, err
	}
	if resolved.KeepAliveTime, err = bounded("keepAliveTimeMs", s.KeepAliveTimeMilliseconds, minEtcdKeepAliveMilliseconds, maxEtcdKeepAliveMsBound, resolved.KeepAliveTime); err != nil {
		return etcdTimeouts{}, err
	}
	if resolved.KeepAliveTimeout, err = bounded("keepAliveTimeoutMs", s.KeepAliveTimeoutMilliseconds, minEtcdKeepAliveTimeoutMS, maxEtcdKeepAliveTimeoutMS, resolved.KeepAliveTimeout); err != nil {
		return etcdTimeouts{}, err
	}
	return resolved, nil
}

// authorityTimeouts projects the resolved waits onto the adapter contract.
func (t etcdTimeouts) authorityTimeouts() etcd.Timeouts { return etcd.Timeouts{Write: t.Write} }

func firstEtcdTimeouts(waits []etcdTimeouts) etcdTimeouts {
	if len(waits) == 0 {
		return defaultETCDTimeouts
	}
	return waits[0]
}

func (c serveConfig) etcdTimeouts() (etcdTimeouts, error) {
	return c.ETCDTimeouts.resolve()
}

// connectETCD dials one HTTPS endpoint set. Without an explicit timeout value
// the documented defaults apply, which keeps operator commands unchanged.
func connectETCD(endpoints []string, transport *tls.Config, timeouts ...etcdTimeouts) (*clientv3.Client, error) {
	resolved := defaultETCDTimeouts
	if len(timeouts) != 0 {
		resolved = timeouts[0]
	}
	if len(endpoints) == 0 {
		return nil, errors.New("etcd endpoints are required")
	}
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" || u.User != nil ||
			u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, errors.New("invalid HTTPS etcd endpoint")
		}
	}
	return clientv3.New(clientv3.Config{
		Endpoints: endpoints, TLS: transport,
		DialTimeout: resolved.Dial, DialKeepAliveTime: resolved.KeepAliveTime, DialKeepAliveTimeout: resolved.KeepAliveTimeout,
	})
}
