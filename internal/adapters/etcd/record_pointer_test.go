package etcd

import "testing"

func TestAuthorityRecordOptionalPointerKeepsStrictShape(t *testing.T) {
	type signed struct {
		Digest string `json:"digest"`
	}
	type record struct {
		Version string  `json:"version"`
		Proof   *signed `json:"proof,omitempty"`
	}
	for _, raw := range []string{`{"version":"v1"}`, `{"version":"v1","proof":{"digest":"exact"}}`} {
		var value record
		if err := decode([]byte(raw), &value); err != nil {
			t.Fatalf("valid optional signed record rejected: %v", err)
		}
	}
	for _, raw := range []string{
		`{"version":"v1","proof":null}`,
		`{"version":"v1","proof":{}}`,
		`{"version":"v1","proof":{"Digest":"exact"}}`,
		`{"version":"v1","proof":{"digest":"exact","digest":"other"}}`,
		`{"version":"v1","proof":{"digest":"exact","unknown":true}}`,
		`{"version":"v1","proof":{"digest":null}}`,
		`{"version":"v1","proof":[]}`,
	} {
		var value record
		if err := decode([]byte(raw), &value); err == nil {
			t.Fatalf("malformed nested authority proof accepted: %s", raw)
		}
	}
}
