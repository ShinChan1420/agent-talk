package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrDirLocked means another `agent-talk serve` already uses this data folder.
var ErrDirLocked = errors.New("data folder is in use")

// LockDataDir takes an exclusive lock on dir for this process, so only one
// `agent-talk serve` (one MCP client) can speak for an agent at a time. A
// second copy, for example one an AI started from a shell to answer its own
// approval prompts, refuses to start. The OS drops the lock when the process
// exits, so a crash never leaves the folder stuck.
func LockDataDir(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "serve.lock")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		b := make([]byte, 32)
		n, _ := f.ReadAt(b, 0)
		f.Close()
		holder := strings.TrimSpace(string(b[:n]))
		if _, perr := strconv.Atoi(holder); perr != nil {
			holder = "unknown"
		}
		return nil, fmt.Errorf("%w: another `agent-talk serve` (pid %s) is already running for %s. Only one AI client can use an agent at a time; close the other one first", ErrDirLocked, holder, dir)
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	return func() { unlockFile(f); f.Close() }, nil
}
