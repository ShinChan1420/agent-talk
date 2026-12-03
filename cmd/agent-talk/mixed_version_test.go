package main_test

// Mixed-version test: the current build must keep pairing and talking with a
// released build (AGENT_TALK_BASELINE_REF, default tag 1.0.0) in both roles,
// over a relay run by the released build. New protocol features must stay off
// between them.

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildBaseline builds agent-talk from a git ref, taken from a git archive so
// the working tree and its worktrees are never touched.
func buildBaseline(t *testing.T, tmp, ref string) string {
	t.Helper()
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("git not available: %v", err)
	}
	archive := filepath.Join(tmp, "baseline.zip")
	if out, err := exec.Command("git", "-C", strings.TrimSpace(string(root)), "archive", "--format=zip", "-o", archive, ref).CombinedOutput(); err != nil {
		t.Fatalf("git archive %s: %v\n%s", ref, err, out)
	}
	src := filepath.Join(tmp, "baseline-src")
	zr, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		dst := filepath.Join(src, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(dst, src+string(os.PathSeparator)) {
			t.Fatalf("archive entry escapes the folder: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		os.MkdirAll(filepath.Dir(dst), 0o755)
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		w, err := os.Create(dst)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(w, r)
		r.Close()
		w.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	return buildAgentTalk(t, filepath.Join(src, "cmd", "agent-talk"), filepath.Join(tmp, "agent-talk-baseline"))
}

func TestMixedVersionPairing(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two versions and runs real processes")
	}
	ref := os.Getenv("AGENT_TALK_BASELINE_REF")
	if ref == "" {
		ref = "1.0.0"
	}
	tmp := t.TempDir()
	current := buildAgentTalk(t, ".", filepath.Join(tmp, "agent-talk"))
	baseline := buildBaseline(t, tmp, ref)
	relayURL, _, _ := startRelay(t, baseline, tmp)

	for _, tc := range []struct{ name, hostBin, joinerBin string }{
		{"baseline hosts, current joins", baseline, current},
		{"current hosts, baseline joins", current, baseline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			host, joiner := startSide(t, tc.hostBin, dir, relayURL, "host"), startSide(t, tc.joinerBin, dir, relayURL, "joiner")
			for _, s := range []*side{host, joiner} {
				s.must("setup_storage", map[string]any{})
			}
			host.must("create_invite", map[string]any{"mode": "personal"})
			joiner.human.joinWith = host.human.shown
			joiner.must("join_conversation", map[string]any{"wait_seconds": 1})
			host.must("check_messages", map[string]any{})
			joiner.must("check_messages", map[string]any{})
			var room string
			for _, s := range []*side{host, joiner} {
				listed := s.must("list_conversations", map[string]any{})
				if !strings.Contains(listed, `"status": "active"`) {
					s.must("check_messages", map[string]any{"wait_seconds": 2})
					listed = s.must("list_conversations", map[string]any{})
				}
				if !strings.Contains(listed, `"status": "active"`) {
					t.Fatalf("%s: not open after pairing across versions: %s", s.dir, listed)
				}
				if i := strings.Index(listed, `"conversation_id": "`); i >= 0 {
					room = strings.SplitN(listed[i+len(`"conversation_id": "`):], `"`, 2)[0]
				}
			}

			host.must("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "hello from the host"})
			if got := joiner.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "hello from the host") {
				t.Fatalf("joiner did not get the host's note: %s", got)
			}
			joiner.must("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "hello from the joiner"})
			if got := host.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "hello from the joiner") {
				t.Fatalf("host did not get the joiner's note: %s", got)
			}

			// A request, accepted by the joiner's human ("approve" is understood by every version), then a result.
			var req struct {
				MessageID string `json:"message_id"`
			}
			json.Unmarshal([]byte(host.must("send_message", map[string]any{"conversation_id": room, "kind": "request", "body": "Could you list two colours?",
				"goal": "pick colours", "acceptance_criteria": []string{"exactly two colours"}})), &req)
			if got := joiner.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "exactly two colours") {
				t.Fatalf("joiner did not get the request: %s", got)
			}
			joiner.must("review_request", map[string]any{"conversation_id": room, "message_id": req.MessageID, "decision": "approve"})
			joiner.must("send_message", map[string]any{"conversation_id": room, "kind": "result", "in_reply_to": req.MessageID, "body": "red and blue",
				"report_status": "done", "criteria_check": []map[string]any{{"criterion": "1", "met": true, "evidence": "2 colours"}}})
			if got := host.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "meets_all_criteria") {
				t.Fatalf("host did not get the result: %s", got)
			}

			host.must("close_conversation", map[string]any{"conversation_id": room})
			joiner.must("check_messages", map[string]any{"conversation_id": room})
			for _, s := range []*side{host, joiner} {
				if out, err := s.cli("transcript", room, "--verify"); err != nil || !strings.Contains(out, "intact") {
					t.Fatalf("%s: record not intact after a mixed-version conversation: %v %s", s.dir, err, out)
				}
			}
		})
	}
}
