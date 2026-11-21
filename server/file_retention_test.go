package server

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRemoveTaskFilesStagedMovesAndCommits pins the P0-3 cleanup mechanics on the
// filesystem level (no DB): staging renames the task dir + exp transcripts into a
// staging dir, commit removes them for real, and a missing task is a clean no-op.
func TestRemoveTaskFilesStagedMovesAndCommits(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	dataDir := s.m.dir

	// Fixture: one terminal task dir + two of its transcripts + one foreign file
	// that must survive.
	taskDir := filepath.Join(dataDir, "tasks", "901")
	if err := os.MkdirAll(filepath.Join(taskDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "transcripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "sub", "artifact.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	trA := filepath.Join(dataDir, "transcripts", "exp55-main.jsonl")
	trB := filepath.Join(dataDir, "transcripts", "exp55-planner.jsonl")
	keep := filepath.Join(dataDir, "transcripts", "exp56-main.jsonl")
	convKeep := filepath.Join(dataDir, "transcripts", "conv-999.jsonl")
	for _, p := range []string{trA, trB, keep, convKeep} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	n, err := s.removeTaskFilesStaged("901", 55)
	if err != nil {
		t.Fatalf("removeTaskFilesStaged: %v", err)
	}
	if n != 3 {
		t.Fatalf("removed %d items, want 3 (task dir + 2 transcripts)", n)
	}
	for _, gone := range []string{taskDir, trA, trB} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after commit", gone)
		}
	}
	for _, kept := range []string{keep, convKeep} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("%s was wrongly removed: %v", kept, err)
		}
	}
	// No staging residue.
	residue, err := filepath.Glob(filepath.Join(dataDir, fileRetentionStagingRoot, "*"))
	if err == nil && len(residue) > 0 {
		t.Fatalf("staging dir residue left behind: %v", residue)
	}
}

// TestRemoveTaskFilesStagedNoop pins that a task with no disk footprint is a clean
// zero — the retention loop must not count or log such tasks.
func TestRemoveTaskFilesStagedNoop(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	n, err := s.removeTaskFilesStaged("404", 404)
	if err != nil {
		t.Fatalf("noop task returned error: %v", err)
	}
	if n != 0 {
		t.Fatalf("noop task removed %d items, want 0", n)
	}
}

// TestFileRetentionPolicyFromSettingsDefaults pins the settings parsing without a
// live database: nil pg must yield the 30-day default, never a 0 (which would
// silently disable retention).
func TestFileRetentionPolicyFromSettingsDefaults(t *testing.T) {
	s := &Server{}
	p := s.fileRetentionPolicyFromSettings()
	if p.TaskFileKeepDays != 30 {
		t.Fatalf("default keep days = %d, want 30", p.TaskFileKeepDays)
	}
}
