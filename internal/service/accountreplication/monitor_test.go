package accountreplication

import (
	"context"
	"errors"
	"testing"
	"time"
)

func ok(errs int64) Sample {
	return Sample{Exists: true, Enabled: true, ApplyRunning: true, ErrorCount: errs}
}

func TestJudge(t *testing.T) {
	tests := []struct {
		name    string
		samples []Sample
		want    []Verdict
	}{
		{"healthy", []Sample{ok(0), ok(0)}, []Verdict{Healthy, Healthy}},
		{"old handled errors on first sample are not new", []Sample{ok(3), ok(3)}, []Verdict{Healthy, Healthy}},
		{"counter growth is conflict even with live worker", []Sample{ok(0), ok(1), ok(2), ok(2)}, []Verdict{Healthy, Conflict, Conflict, Healthy}},
		{"disable on error is conflict", []Sample{ok(0), {Exists: true, Enabled: false, ErrorCount: 1}}, []Verdict{Healthy, Conflict}},
		{"manually disabled is interrupted", []Sample{ok(0), {Exists: true, Enabled: false}}, []Verdict{Healthy, Interrupted}},
		{"missing subscription is interrupted", []Sample{{}}, []Verdict{Interrupted}},
		{"one missing worker sample is tolerated", []Sample{ok(0), {Exists: true, Enabled: true}, ok(0)}, []Verdict{Healthy, Healthy, Healthy}},
		{"stalled worker is interrupted", []Sample{ok(0), {Exists: true, Enabled: true}, {Exists: true, Enabled: true}}, []Verdict{Healthy, Healthy, Interrupted}},
		{"stats reset is a new baseline", []Sample{ok(5), ok(0), ok(0)}, []Verdict{Healthy, Healthy, Healthy}},
		{"stalled worker with old errors and no growth is interrupted", []Sample{{Exists: true, Enabled: true, ErrorCount: 2}, {Exists: true, Enabled: true, ErrorCount: 2}}, []Verdict{Healthy, Interrupted}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var j Judge
			for i, s := range tc.samples {
				if got := j.Observe(s); got != tc.want[i] {
					t.Fatalf("sample %d: got %s want %s", i, got, tc.want[i])
				}
			}
		})
	}
}

type fakeSource struct {
	samples []Sample
	err     error
}

func (f *fakeSource) Sample(context.Context) (Sample, error) {
	if f.err != nil {
		return Sample{}, f.err
	}
	s := f.samples[0]
	if len(f.samples) > 1 {
		f.samples = f.samples[1:]
	}
	return s, nil
}

func TestMonitorReportsAndIgnoresReadErrors(t *testing.T) {
	src := &fakeSource{samples: []Sample{ok(0), ok(1)}}
	m := NewMonitor("s", src, time.Second)
	var got []Verdict
	m.report = func(_ string, v Verdict) { got = append(got, v) }
	for range 2 {
		if _, err := m.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || got[0] != Healthy || got[1] != Conflict {
		t.Fatalf("verdicts %v", got)
	}
	src.err = errors.New("down")
	if v, err := m.Check(context.Background()); err == nil || v != Healthy || len(got) != 2 {
		t.Fatal("a read error must not produce a replication verdict")
	}
}

func TestNewMonitorBounds(t *testing.T) {
	if NewMonitor("s", nil, time.Second) != nil || NewMonitor("s", &fakeSource{}, time.Millisecond) != nil || NewMonitor("s", &fakeSource{}, time.Hour) != nil {
		t.Fatal("invalid monitor accepted")
	}
}
