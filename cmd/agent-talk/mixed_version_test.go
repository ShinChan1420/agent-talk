package main_test

// Mixed-version test: the current build must keep pairing and talking with a
// released build (AGENT_TALK_BASELINE_REF, default tag 1.0.0) in both roles,
// over a relay run by the released build.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// buildBaseline builds agent-talk at ref from a private clone, so the working
// tree, its index and its worktrees are never touched.
func buildBaseline(t *testing.T, tmp, ref string) string {
	t.Helper()
	// A git hook running the tests exports GIT_INDEX_FILE / GIT_DIR; the clone must never use them.
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "GIT_") })
	git := func(args ...string) *exec.Cmd {
		cmd := exec.Command("git", args...)
		cmd.Env = env
		return cmd
	}
	root, err := git("rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not a git checkout, or git not available: %v", err)
	}
	src := filepath.Join(tmp, "baseline-src")
	for _, args := range [][]string{
		{"clone", "-q", "--no-checkout", strings.TrimSpace(string(root)), src},
		{"-C", src, "checkout", "-q", ref},
	} {
		if out, err := git(args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s(a shallow clone needs: git fetch --tags)", args, err, out)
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
	t.Setenv("AGENT_TALK_TEST_RELAY", "") // always the released build's relay
	tmp := t.TempDir()
	current := buildAgentTalk(t, ".", filepath.Join(tmp, "agent-talk"))
	baseline := buildBaseline(t, tmp, ref)
	relayURL, _, _ := startRelay(t, baseline, tmp)

	for _, tc := range []struct{ name, hostBin, joinerBin string }{
		{"baseline hosts, current joins", baseline, current},
		{"current hosts, baseline joins", current, baseline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			host, joiner := startSide(t, tc.hostBin, dir, relayURL, "host"), startSide(t, tc.joinerBin, dir, relayURL, "joiner")
			host.must("setup_storage", map[string]any{})
			joiner.must("setup_storage", map[string]any{})
			host.must("create_invite", map[string]any{"mode": "personal"})
			joiner.human.joinWith = host.human.shown
			var card core.PairEvent
			json.Unmarshal([]byte(joiner.must("join_conversation", map[string]any{"wait_seconds": 1})), &card)
			room := card.ConversationID
			if room == "" {
				t.Fatal("join_conversation returned no conversation id")
			}
			host.must("check_messages", map[string]any{})
			joiner.must("check_messages", map[string]any{})
			for _, s := range []*side{host, joiner} {
				s.must("check_messages", map[string]any{"conversation_id": room})
			}
			for _, s := range []*side{host, joiner} {
				if listed := s.must("list_conversations", map[string]any{}); !strings.Contains(listed, `"status": "active"`) {
					t.Fatalf("%s: not open after pairing across versions: %s", s.dir, listed)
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
			if req.MessageID == "" {
				t.Fatal("send_message returned no message id")
			}
			if got := joiner.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "exactly two colours") {
				t.Fatalf("joiner did not get the request: %s", got)
			}
			if out := joiner.must("review_request", map[string]any{"conversation_id": room, "message_id": req.MessageID, "decision": "approve"}); !strings.Contains(out, `"status": "approved"`) {
				t.Fatalf("the human's acceptance was not recorded: %s", out)
			}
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
				out, err := s.cli("transcript", room)
				if err != nil || !strings.Contains(out, "finalized") {
					t.Fatalf("%s: record not sealed, so the close did not reach this side: %v %s", s.dir, err, out)
				}
				if strings.Contains(out, "* security") {
					t.Fatalf("%s: security event in a mixed-version conversation: %s", s.dir, out)
				}
				// The joiner receives the host's final record cross-check; it must have matched.
				if s == joiner && !strings.Contains(out, "* alignment_ok") {
					t.Fatalf("the final record cross-check across versions did not pass: %s", out)
				}
			}
		})
	}
}
