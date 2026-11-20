//go:build windows

package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsPolicyACL(t *testing.T) {
	// A file the current (non-admin) user created and owns must be refused.
	p := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(p, []byte("{}"), 0o644)
	if err := checkPolicyOwnership(p); err == nil {
		t.Fatal("user-owned, user-writable policy accepted")
	}
	// win.ini and C:\Windows are owned by TrustedInstaller and read-only for Users.
	win := filepath.Join(os.Getenv("SystemRoot"), "win.ini")
	if err := checkPolicyOwnership(win); err != nil {
		t.Fatalf("admin-protected file refused: %v", err)
	}
}
