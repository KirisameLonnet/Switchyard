//go:build linux || freebsd

package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const journalChildRole = "SWITCHYARD_TEST_JOURNAL_CHILD"
const journalTestDirectory = "SWITCHYARD_TEST_JOURNAL_DIRECTORY"

func TestNodeJournalSurvivesOwnerCrash(t *testing.T) {
	type record struct {
		Phase string `json:"phase"`
		Fence uint64 `json:"fence"`
	}
	const recordPath = "prepared.json"
	want := record{Phase: "prepared", Fence: 7}
	if role := os.Getenv(journalChildRole); role != "" {
		directory := os.Getenv(journalTestDirectory)
		if role == "worker" {
			lock := os.NewFile(3, "worker-lock")
			defer lock.Close()
			if _, err := lock.Stat(); err != nil {
				t.Fatal(err)
			}
			fmt.Println("worker-ready")
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(filepath.Join(directory, "release")); err == nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("test did not release the journal worker")
		}
		journal, err := openNodeJournal(directory)
		if err != nil {
			t.Fatal(err)
		}
		defer journal.close()
		if err := journal.writeRecord(recordPath, 1024, want); err != nil {
			t.Fatal(err)
		}
		worker := journalChild(t, directory, "worker")
		worker.ExtraFiles = []*os.File{journal.lock}
		worker.Stdout, worker.Stderr = os.Stdout, os.Stderr
		if err := worker.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}

	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	owner := journalChild(t, directory, "owner")
	stdout, err := owner.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	owner.Stderr = os.Stderr
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	releasePath := filepath.Join(directory, "release")
	t.Cleanup(func() {
		_ = os.WriteFile(releasePath, nil, 0600)
		_ = owner.Process.Kill()
		_ = owner.Wait()
	})
	reader := bufio.NewReader(stdout)
	if ready, err := reader.ReadString('\n'); err != nil || ready != "worker-ready\n" {
		detail, _ := io.ReadAll(reader)
		t.Fatalf("journal native worker did not hold the lock: %v %q %s", err, ready, detail)
	}
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Wait(); err == nil {
		t.Fatal("journal owner unexpectedly exited cleanly")
	}
	if other, err := openNodeJournal(directory); other != nil || !errors.Is(err, ErrJournalBusy) {
		if other != nil {
			other.close()
		}
		t.Fatalf("journal opened while an inherited native worker held it: %v", err)
	}
	if err := os.WriteFile(releasePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		journal, err := openNodeJournal(directory)
		if errors.Is(err, ErrJournalBusy) {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		defer journal.close()
		var recovered record
		if found, err := journal.readRecord(recordPath, 1024, &recovered); err != nil || !found || recovered != want {
			t.Fatalf("did not recover the exact durable record: %+v, %v", recovered, err)
		}
		return
	}
	t.Fatal("native worker did not release the lock")
}

func journalChild(t *testing.T, directory, role string) *exec.Cmd {
	t.Helper()
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run", "^TestNodeJournalSurvivesOwnerCrash$", "-test.timeout", "12s")
	command.Env = append(os.Environ(), journalChildRole+"="+role, journalTestDirectory+"="+directory)
	return command
}
