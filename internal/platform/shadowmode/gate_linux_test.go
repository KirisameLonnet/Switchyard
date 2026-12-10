package shadowmode

import (
	"testing"

	"switchyard/internal/domain"
)

func TestGateRefusesEveryWriteInShadowMode(t *testing.T) {
	if err := Set(domain.ShadowModeShadow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ResetForTest)
	if Load() != domain.ShadowModeShadow {
		t.Fatal("shadow mode was not recorded")
	}
	if err := Write(); err == nil {
		t.Fatal("shadow mode allowed a native write")
	}
	// A caller cannot opt into a write by passing another mode.
	if err := Guard(domain.ShadowModeActive); err == nil {
		t.Fatal("shadow mode allowed a write through an explicit mode")
	}
	if err := Guard(""); err == nil {
		t.Fatal("an invalid mode allowed a write")
	}
}

func TestGateAllowsWritesInActiveMode(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	if err := Set(domain.ShadowModeActive); err != nil {
		t.Fatal(err)
	}
	if err := Write(); err != nil {
		t.Fatalf("active mode refused a write: %v", err)
	}
	if err := Guard(domain.ShadowModeActive); err != nil {
		t.Fatalf("active mode refused a guarded write: %v", err)
	}
	if err := Set(""); err == nil {
		t.Fatal("an invalid mode was accepted")
	}
}

func TestGateNeverLeavesShadowMode(t *testing.T) {
	if err := Set(domain.ShadowModeShadow); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ResetForTest)
	if err := Set(domain.ShadowModeActive); err == nil {
		t.Fatalf("a running node left shadow mode: load=%q", Load())
	}
	if Load() != domain.ShadowModeShadow || Write() == nil {
		t.Fatal("leaving shadow mode re-enabled native writes")
	}
}
