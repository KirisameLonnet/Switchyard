package accountreplication

import (
	"context"
	"errors"
	"testing"
	"time"
)

func ok(conflicts int64) Sample {
	return Sample{Exists: true, Enabled: true, ApplyRunning: true, Conflicts: conflicts}
}

func TestJudge(t *testing.T) {
	tests := []struct {
		name    string
		samples []Sample
		want    []Verdict
	}{
		{"healthy", []Sample{ok(0), ok(0)}, []Verdict{Healthy, Healthy}},
		{"conflict persists until the counters are reset", []Sample{ok(0), ok(1), ok(1), ok(2), ok(0)}, []Verdict{Healthy, Conflict, Conflict, Conflict, Healthy}},
		{"unreset conflict on the first sample still alerts", []Sample{ok(3)}, []Verdict{Conflict}},
		{"conflict while the worker restarts after every error", []Sample{ok(1), {Exists: true, Enabled: true, Conflicts: 1}, {Exists: true, Enabled: true, Conflicts: 1}}, []Verdict{Conflict, Conflict, Conflict}},
		{"conflict on a disabled subscription", []Sample{{Exists: true, Conflicts: 1}}, []Verdict{Conflict}},
		{"manually disabled is interrupted", []Sample{ok(0), {Exists: true, Enabled: false}}, []Verdict{Healthy, Interrupted}},
		{"missing subscription is interrupted", []Sample{{}}, []Verdict{Interrupted}},
		{"one missing worker sample is tolerated", []Sample{ok(0), {Exists: true, Enabled: true}, ok(0)}, []Verdict{Healthy, Healthy, Healthy}},
		{"peer down: no worker for two samples is interrupted, not conflict", []Sample{ok(0), {Exists: true, Enabled: true}, {Exists: true, Enabled: true}}, []Verdict{Healthy, Healthy, Interrupted}},
		{"peer back: worker returns and health resumes", []Sample{{Exists: true, Enabled: true}, {Exists: true, Enabled: true}, ok(0)}, []Verdict{Healthy, Interrupted, Healthy}},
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
	m.report = func(_ string, v Verdict, _ Detail) { got = append(got, v) }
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

type fakeComparer struct {
	results [][]Divergence
	errs    []error
	calls   int
}

func (f *fakeComparer) Compare(context.Context) ([]Divergence, error) {
	i := min(f.calls, len(f.results)-1)
	f.calls++
	return f.results[i], f.errs[i]
}

func TestMonitorRowComparison(t *testing.T) {
	row := Divergence{Table: "public.t", Key: "(1)"}
	other := Divergence{Table: "public.t", Key: "(2)"}
	down := ErrPeerUnreachable
	tests := []struct {
		name    string
		results [][]Divergence
		errs    []error
		want    []Verdict
	}{
		{"equal rows", [][]Divergence{nil, nil}, []error{nil, nil}, []Verdict{Healthy, Healthy}},
		{"one cycle of difference is replication lag", [][]Divergence{{row}, nil}, []error{nil, nil}, []Verdict{Healthy, Healthy}},
		{"same row on two cycles is conflict until fixed", [][]Divergence{{row}, {row}, {row}, nil}, []error{nil, nil, nil, nil}, []Verdict{Healthy, Conflict, Conflict, Healthy}},
		{"different rows each cycle are not persistent", [][]Divergence{{row}, {other}}, []error{nil, nil}, []Verdict{Healthy, Healthy}},
		{"unreachable peer is interrupted", [][]Divergence{nil, nil}, []error{down, nil}, []Verdict{Interrupted, Healthy}},
		{"unreachable peer resets persistence", [][]Divergence{{row}, nil, {row}}, []error{nil, down, nil}, []Verdict{Healthy, Interrupted, Healthy}},
		{"comparison failure keeps the counter verdict", [][]Divergence{nil}, []error{errors.New("sql")}, []Verdict{Healthy}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMonitor("s", &fakeSource{samples: []Sample{ok(0)}}, time.Second).WithComparer(&fakeComparer{results: tc.results, errs: tc.errs})
			var details []Detail
			m.report = func(_ string, _ Verdict, d Detail) { details = append(details, d) }
			for i, want := range tc.want {
				if got, err := m.Check(context.Background()); err != nil || got != want {
					t.Fatalf("cycle %d: got %s (%v) want %s", i, got, err, want)
				}
			}
			if tc.name == "same row on two cycles is conflict until fixed" && (len(details[1].Diverged) != 1 || details[1].Diverged[0] != row) {
				t.Fatalf("detail %v", details[1])
			}
		})
	}
}

func TestMonitorCounterConflictWinsOverCleanComparison(t *testing.T) {
	m := NewMonitor("s", &fakeSource{samples: []Sample{ok(1)}}, time.Second).WithComparer(&fakeComparer{results: [][]Divergence{nil}, errs: []error{nil}})
	m.report = func(string, Verdict, Detail) {}
	if v, _ := m.Check(context.Background()); v != Conflict {
		t.Fatalf("got %s", v)
	}
}

func TestInformationalCountersNeverRaiseAVerdict(t *testing.T) {
	var j Judge
	for _, n := range []int64{0, 5, 9} {
		if v := j.Observe(Sample{Exists: true, Enabled: true, ApplyRunning: true, Informational: n}); v != Healthy {
			t.Fatalf("informational %d gave %s", n, v)
		}
	}
}
