package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"

	"switchyard/internal/domain"
)

func snapshot(kind domain.SnapshotKind, version, content string) domain.Snapshot {
	sum := sha256.Sum256([]byte(content))
	return domain.Snapshot{Kind: kind, Version: version, Digest: hex.EncodeToString(sum[:]), Content: []byte(content)}
}

func snapshotInputs() []domain.Snapshot {
	return []domain.Snapshot{
		snapshot(domain.SnapshotIntent, "i1", "intent"),
		snapshot(domain.SnapshotInventory, "n1", "inventory"),
		snapshot(domain.SnapshotCapabilities, "c1", "capabilities"),
		snapshot(domain.SnapshotSources, "s1", "sources"),
	}
}

func TestSnapshotManifestCanonicalOrder(t *testing.T) {
	inputs := snapshotInputs()
	want, err := BuildSnapshotManifest("compiler-1", inputs)
	if err != nil {
		t.Fatal(err)
	}
	if want.CompilerVersion != "compiler-1" || len(want.Snapshots) != len(inputs) {
		t.Fatalf("incorrect manifest: %#v", want)
	}
	for i, input := range inputs {
		if want.Snapshots[i] != (domain.SnapshotRef{Kind: input.Kind, Version: input.Version, Digest: input.Digest}) {
			t.Fatalf("unexpected reference: %#v", want.Snapshots[i])
		}
	}
	wantBytes, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 100; i++ {
		shuffled := append([]domain.Snapshot(nil), inputs...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		got, err := BuildSnapshotManifest("compiler-1", shuffled)
		if err != nil {
			t.Fatal(err)
		}
		gotBytes, err := json.Marshal(got)
		if err != nil || string(gotBytes) != string(wantBytes) {
			t.Fatalf("input order changed result: %s, %v; want %s", gotBytes, err, wantBytes)
		}
	}
}

func TestSnapshotManifestUnknownKindErrorIsOrderIndependent(t *testing.T) {
	tests := []struct {
		name    string
		kinds   []domain.SnapshotKind
		message string
	}{
		{"nonempty kinds", []domain.SnapshotKind{"zeta", "alpha", "omega"}, `unknown snapshot kind "alpha"`},
		{"empty kind", []domain.SnapshotKind{"zeta", "", "alpha"}, `unknown snapshot kind ""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inputs := snapshotInputs()
			for _, kind := range tt.kinds {
				inputs = append(inputs, snapshot(kind, "v1", "unknown"))
			}
			rng := rand.New(rand.NewSource(1))
			for i := 0; i < 100; i++ {
				rng.Shuffle(len(inputs), func(i, j int) { inputs[i], inputs[j] = inputs[j], inputs[i] })
				got, err := BuildSnapshotManifest("v1", inputs)
				if err == nil || err.Error() != tt.message || !reflect.DeepEqual(got, domain.SnapshotManifest{}) {
					t.Fatalf("got %#v, %v; want no manifest and %q", got, err, tt.message)
				}
			}
		})
	}
}

func TestSnapshotManifestRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name    string
		version string
		mutate  func([]domain.Snapshot) []domain.Snapshot
	}{
		{"empty compiler version", "", nil},
		{"blank compiler version", " \n", nil},
		{"missing", "v1", func(in []domain.Snapshot) []domain.Snapshot { return in[:3] }},
		{"duplicate", "v1", func(in []domain.Snapshot) []domain.Snapshot { return append(in, in[0]) }},
		{"unknown kind", "v1", func(in []domain.Snapshot) []domain.Snapshot {
			return append(in, snapshot("other", "v1", "unknown"))
		}},
		{"blank kind", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Kind = ""; return in }},
		{"blank snapshot version", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Version = " \t"; return in }},
		{"missing digest", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Digest = ""; return in }},
		{"short digest", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Digest = "deadbeef"; return in }},
		{"uppercase digest", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Digest = strings.ToUpper(in[0].Digest); return in }},
		{"non-hex digest", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Digest = strings.Repeat("g", 64); return in }},
		{"wrong digest", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Digest = strings.Repeat("0", 64); return in }},
		{"content tampered", "v1", func(in []domain.Snapshot) []domain.Snapshot { in[0].Content[0] ^= 1; return in }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := snapshotInputs()
			if tt.mutate != nil {
				in = tt.mutate(in)
			}
			if got, err := BuildSnapshotManifest(tt.version, in); err == nil {
				t.Fatalf("expected invalid input to fail; got %#v", got)
			} else if !reflect.DeepEqual(got, domain.SnapshotManifest{}) {
				t.Fatalf("invalid input returned partial manifest: %#v", got)
			}
		})
	}
}

func TestSnapshotManifestTracksVersionsAndContentWithoutAliasing(t *testing.T) {
	in := snapshotInputs()
	initial, err := BuildSnapshotManifest("compiler-1", in)
	if err != nil {
		t.Fatal(err)
	}
	in[0].Content[0] ^= 1
	if initial.Snapshots[0].Digest != snapshotInputs()[0].Digest || initial.Snapshots[0].Version != "i1" {
		t.Fatalf("manifest retained mutable input: %#v", initial)
	}
	in = snapshotInputs()
	in[0].Version = "i2"
	changedVersion, err := BuildSnapshotManifest("compiler-1", in)
	if err != nil || reflect.DeepEqual(initial, changedVersion) {
		t.Fatalf("version change not reflected: %#v, %v", changedVersion, err)
	}
	in[0] = snapshot(domain.SnapshotIntent, "i1", "new intent")
	changedContent, err := BuildSnapshotManifest("compiler-1", in)
	if err != nil || reflect.DeepEqual(initial, changedContent) {
		t.Fatalf("content change not reflected: %#v, %v", changedContent, err)
	}
	changedCompiler, err := BuildSnapshotManifest("compiler-2", snapshotInputs())
	if err != nil || reflect.DeepEqual(initial, changedCompiler) {
		t.Fatalf("compiler change not reflected: %#v, %v", changedCompiler, err)
	}
}

func TestSnapshotManifestRequiresExactlyOneOfEachKind(t *testing.T) {
	for i, input := range snapshotInputs() {
		t.Run(string(input.Kind), func(t *testing.T) {
			in := snapshotInputs()
			without := append(in[:i:i], in[i+1:]...)
			if _, err := BuildSnapshotManifest("v1", without); err == nil {
				t.Fatal("missing snapshot was accepted")
			}
			in = snapshotInputs()
			if _, err := BuildSnapshotManifest("v1", append(in, in[i])); err == nil {
				t.Fatal("duplicate snapshot was accepted")
			}
		})
	}
}

func TestSnapshotManifestConcurrentCalls(t *testing.T) {
	in := snapshotInputs()
	want, err := BuildSnapshotManifest("v1", in)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := BuildSnapshotManifest("v1", in)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("concurrent result: %#v, %v", got, err)
			}
		}()
	}
	wg.Wait()
}
