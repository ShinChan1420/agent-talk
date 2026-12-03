package main_test

// Full-process functional test: real `agent-talk` binary, a real relay
// process over HTTP, and two `agent-talk serve` MCP servers over stdio, each
// driven by an MCP client whose prompt handler plays that side's human.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type humanSide struct {
	mu       sync.Mutex
	folder   string
	sn       string
	shown    string
	joinWith string
	prompts  []string
}

func (h *humanSide) handle(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prompts = append(h.prompts, req.Params.Message)
	schema, _ := json.Marshal(req.Params.RequestedSchema)
	msg := req.Params.Message
	switch {
	case strings.Contains(msg, "Your one-time invite code"):
		h.shown = regexp.MustCompile(`AL1-[PEU]-[A-Z2-7-]+`).FindString(msg)
		return &mcp.ElicitResult{Action: "accept"}, nil
	case strings.Contains(msg, "Paste the one-time code"):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": h.joinWith}}, nil
	case strings.Contains(string(schema), `"answer"`) && strings.Contains(msg, "records be kept"):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": h.folder}}, nil
	case strings.Contains(msg, "safety numbers match"):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": matchDecision(msg, h.sn)}}, nil
	case strings.Contains(msg, "type exactly"):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": core.AcceptPhrase}}, nil
	case strings.Contains(string(schema), `"confirm"`):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": "confirm"}}, nil
	}
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": "approve"}}, nil
}

type side struct {
	t     *testing.T
	cs    *mcp.ClientSession
	human *humanSide
	dir   string
	bin   string
}

func (s *side) call(name string, args map[string]any) (string, bool) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res, err := s.cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		s.t.Fatalf("%s: %v", name, err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func (s *side) must(name string, args map[string]any) string {
	s.t.Helper()
	out, isErr := s.call(name, args)
	if isErr {
		s.t.Fatalf("%s failed: %s", name, out)
	}
	return out
}

func (s *side) cli(args ...string) (string, error) {
	cmd := exec.Command(s.bin, args...)
	cmd.Env = append(os.Environ(), "AGENT_TALK_TEST_NO_OS_LOCK=1", "AGENT_TALK_DATA_DIR="+s.dir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRealProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs real processes")
	}
	tmp := t.TempDir()
	bin := buildAgentTalk(t, ".", filepath.Join(tmp, "agent-talk"))
	relayURL, relayState, external := startRelay(t, bin, tmp)
	alice, bob := startSide(t, bin, tmp, relayURL, "alice"), startSide(t, bin, tmp, relayURL, "bob")

	// 1. Each human chooses a records folder.
	for _, s := range []*side{alice, bob} {
		if out, isErr := s.call("create_invite", map[string]any{}); !isErr || !strings.Contains(out, "STORAGE NOT SET UP") {
			t.Fatalf("invite before storage: %s", out)
		}
		s.must("setup_storage", map[string]any{})
	}

	// 2. Pair with a code.
	if out := alice.must("create_invite", map[string]any{"mode": "personal"}); alice.human.shown == "" || strings.Contains(out, alice.human.shown) {
		t.Fatalf("code handling wrong: %s", out)
	}
	bob.human.joinWith = alice.human.shown // the humans pass the code between themselves
	var card core.PairEvent
	json.Unmarshal([]byte(bob.must("join_conversation", map[string]any{"wait_seconds": 1})), &card)
	alice.must("check_messages", map[string]any{})
	bob.must("check_messages", map[string]any{})
	room := card.ConversationID
	var conv struct {
		Conversations []core.ConversationInfo `json:"conversations"`
	}
	listed := alice.must("list_conversations", map[string]any{}) // starts with the peer-data notice (agent cards)
	json.Unmarshal([]byte(listed[strings.Index(listed, "{"):]), &conv)
	sn := conv.Conversations[0].SafetyNumber
	if sn == "" || conv.Conversations[0].YourID == "" || conv.Conversations[0].PeerID == "" {
		t.Fatalf("identity cards missing: %+v", conv)
	}

	// 3. The one-time code identified both sides: the conversation is open
	// without a second confirmation, and both were told who is on the other side.
	alice.must("check_messages", map[string]any{"conversation_id": room})
	bob.must("check_messages", map[string]any{"conversation_id": room})
	listed = alice.must("list_conversations", map[string]any{})
	if !strings.Contains(listed, `"identity_verified_by": "paired with your one-time code"`) || !strings.Contains(listed, `"status": "active"`) {
		t.Fatalf("not open after pairing with the code: %s", listed)
	}

	// 4. A request with acceptance criteria, approved by the human, answered with a report.
	var req struct {
		MessageID string `json:"message_id"`
	}
	json.Unmarshal([]byte(alice.must("send_message", map[string]any{"conversation_id": room, "kind": "request", "subject": "status summary",
		"body": "Could you summarise the sprint status?", "goal": "standup prep", "acceptance_criteria": []string{"under 50 words", "mentions blockers"}})), &req)
	got := bob.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5})
	if !strings.Contains(got, "mentions blockers") || !strings.Contains(got, `"treat_as": "request"`) {
		t.Fatalf("bob got: %s", got)
	}
	bob.must("review_request", map[string]any{"conversation_id": room, "message_id": req.MessageID, "decision": "accept"})
	bob.must("send_message", map[string]any{"conversation_id": room, "kind": "result", "in_reply_to": req.MessageID,
		"body": "Sprint on track; one blocker: staging DB access.", "report_status": "done",
		"criteria_check": []map[string]any{{"criterion": "1", "met": true, "evidence": "9 words"}, {"criterion": "2", "met": true, "evidence": "staging DB"}}})
	if got := alice.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5}); !strings.Contains(got, "meets_all_criteria") {
		t.Fatalf("alice result: %s", got)
	}

	// 5. Sensitive info: three red warnings + typed sentence; never recorded.
	n := len(alice.human.prompts)
	alice.must("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "VPN password: Corr3ct-Horse-Battery"})
	if len(alice.human.prompts)-n != 4 {
		t.Fatalf("expected 4 prompts, got %d", len(alice.human.prompts)-n)
	}
	bob.must("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 5})
	for _, s := range []*side{alice, bob} {
		tr := s.must("get_transcript", map[string]any{"conversation_id": room})
		if strings.Contains(tr, "Corr3ct-Horse") || !strings.Contains(tr, "[REDACTED:password]") {
			t.Fatalf("transcript leak: %s", tr)
		}
	}

	// 6. End the conversation; both records sealed; CLI verifies them.
	alice.must("close_conversation", map[string]any{"conversation_id": room})
	bob.must("check_messages", map[string]any{"conversation_id": room})
	for _, s := range []*side{alice, bob} {
		out, err := s.cli("transcript", room, "--verify")
		if err != nil || !strings.Contains(out, "intact") {
			t.Fatalf("cli verify: %v %s", err, out)
		}
		out, _ = s.cli("transcript", room)
		if !strings.Contains(out, "finalized") || strings.Contains(out, "Corr3ct") || strings.Contains(out, "* security") {
			t.Fatalf("cli transcript: %s", out)
		}
		if s == bob && !strings.Contains(out, "* alignment_ok") {
			t.Fatalf("bob did not confirm alice's final record cross-check: %s", out)
		}
	}

	// 7. The relay kept nothing it delivered and never saw plaintext.
	time.Sleep(200 * time.Millisecond)
	if p := os.Getenv("AGENT_TALK_TEST_RELAY_STATE"); p != "" {
		relayState = p
	}
	if external && os.Getenv("AGENT_TALK_TEST_RELAY_STATE") == "" {
		return
	}
	raw, _ := os.ReadFile(relayState)
	for _, leak := range []string{"sprint", "Sprint", "Corr3ct", "blocker", "alice", "bob"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("relay state contains %q", leak)
		}
	}
	var st struct {
		Rooms map[string]struct {
			Messages []json.RawMessage `json:"messages"`
		} `json:"rooms"`
	}
	json.Unmarshal(raw, &st)
	if len(st.Rooms[room].Messages) != 0 {
		t.Fatalf("relay still holds %d messages", len(st.Rooms[room].Messages))
	}
}

// buildAgentTalk builds the agent-talk command from srcDir (the cmd/agent-talk
// package directory) into out.
func buildAgentTalk(t *testing.T, srcDir, out string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	build := exec.Command("go", "build", "-buildvcs=false", "-tags", "agenttalk_nodesktop", "-o", out, ".")
	build.Dir = srcDir
	build.Env = append(os.Environ(), "GOWORK=off") // build each tree on its own module, not a developer's workspace
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", srcDir, err, b)
	}
	return out
}

// startRelay runs a relay process from bin, or uses an already-running one
// (e.g. the Docker container: AGENT_TALK_TEST_RELAY=http://127.0.0.1:8787).
func startRelay(t *testing.T, bin, tmp string) (url, statePath string, external bool) {
	t.Helper()
	url = os.Getenv("AGENT_TALK_TEST_RELAY")
	statePath = filepath.Join(tmp, "relay.json")
	external = url != ""
	if !external {
		port := freePort(t)
		url = fmt.Sprintf("http://127.0.0.1:%d", port)
		relay := exec.Command(bin, "relay", "--listen", fmt.Sprintf("127.0.0.1:%d", port), "--state", statePath)
		if err := relay.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { relay.Process.Kill() })
	}
	for i := 0; ; i++ {
		if r, err := http.Get(url + "/healthz"); err == nil && r.StatusCode == 200 {
			break
		}
		if i > 100 {
			t.Fatal("relay did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return url, statePath, external
}

// startSide initialises an agent called name and connects an MCP client to
// its `serve` process (from bin), with a scripted human answering prompts.
func startSide(t *testing.T, bin, tmp, relayURL, name string) *side {
	t.Helper()
	dir := filepath.Join(tmp, name)
	s := &side{t: t, dir: dir, bin: bin, human: &humanSide{folder: filepath.Join(tmp, name+"-records-parent")}}
	os.MkdirAll(s.human.folder, 0o700)
	if out, err := s.cli("init", "--name", name, "--relay", relayURL); err != nil {
		t.Fatalf("init: %v %s", err, out)
	}
	cmd := exec.Command(bin, "serve")
	cmd.Env = append(os.Environ(), "AGENT_TALK_TEST_NO_OS_LOCK=1", "AGENT_TALK_DATA_DIR="+dir)
	client := mcp.NewClient(&mcp.Implementation{Name: name + "-client", Version: "1"}, &mcp.ClientOptions{ElicitationHandler: s.human.handle})
	cs, err := client.Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	s.cs = cs
	return s
}

// matchDecision plays a human comparing the number on screen with the one read to them.
func matchDecision(shown, heard string) string {
	if heard != "" && strings.Contains(shown, heard) {
		return "approve"
	}
	return "deny"
}
