//go:build !windows

package core

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func checkPolicyOwnership(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot read file owner")
		}
		if sys.Uid != 0 {
			return errors.New(p + " is not owned by root")
		}
		if st.Mode().Perm()&0o022 != 0 {
			return errors.New(p + " is writable by non-root users")
		}
	}
	return nil
}
