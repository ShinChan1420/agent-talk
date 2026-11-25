package core

import (
	"fmt"
	"strings"
	"testing"
)

func TestWarningsDedupedAndCapped(t *testing.T) {
	a := &Agent{Store: &Store{Dir: t.TempDir()}}
	for i := 0; i < 50; i++ {
		a.warn("relay: connection refused") // relay down, polled every few seconds
	}
	if len(a.pendingWarns) != 1 {
		t.Fatalf("repeated warning queued %d times", len(a.pendingWarns))
	}
	for i := 0; i < 30; i++ {
		a.warn(fmt.Sprintf("warning %d", i))
	}
	res := a.drain("")
	if len(res.Warnings) != MaxWarningsShown+1 || !strings.Contains(res.Warnings[MaxWarningsShown], "11 more warning(s)") {
		t.Fatalf("not capped: %d %q", len(res.Warnings), res.Warnings[len(res.Warnings)-1])
	}
	if res = a.drain(""); len(res.Warnings) != 11 {
		t.Fatalf("rest not delivered next time: %d", len(res.Warnings))
	}
}
