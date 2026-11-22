package core

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The lock is per process (flock/LockFileEx), so the second holder must be a
// different process: re-run this test binary as a child.
func TestLockDataDirOneServePerFolder(t *testing.T) {
	if d := os.Getenv("AT_LOCK_CHILD_DIR"); d != "" {
		_, err := LockDataDir(d)
		if errors.Is(err, ErrDirLocked) {
			os.Exit(3)
		}
		if err != nil {
			os.Exit(4)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	unlock, err := LockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	child := func() int {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLockDataDirOneServePerFolder$")
		cmd.Env = append(os.Environ(), "AT_LOCK_CHILD_DIR="+dir)
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	if code := child(); code != 3 {
		t.Fatalf("second serve on a locked folder: exit %d, want 3 (refused)", code)
	}
	unlock()
	if code := child(); code != 0 {
		t.Fatalf("after unlock: exit %d, want 0", code)
	}
}

func TestLockDataDirMessageNamesHolder(t *testing.T) {
	dir := t.TempDir()
	unlock, err := LockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	b, _ := os.ReadFile(dir + "/serve.lock")
	if strings.TrimSpace(string(b)) == "" {
		t.Fatal("lock file should hold the pid")
	}
}
