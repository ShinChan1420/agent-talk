package mcpserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/ShinChan1420/agent-talk/internal/mcpserver"
	"github.com/ShinChan1420/agent-talk/internal/relay"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type client struct {
	t        *testing.T
	cs       *mcp.ClientSession
	agent    *core.Agent
	prompts  []string
	approve  bool
	sn       string
	folder   string
	shown    string // code Agent Talk showed this human
	url      string // hosted connection URL
	joinWith string // code this human pastes when joining
}

var codeRe = regexp.MustCompile(`AL1-[PEU]-[A-Z2-7-]+`)

func newClient(t *testing.T, relayURL, name string, elicitation bool) *client {
	return newClientStorage(t, relayURL, name, elicitation, true)
}

func newClientStorage(t *testing.T, relayURL, name string, elicitation, storage bool) *client {
	cfg := core.DefaultConfig()
	cfg.AgentName, cfg.DataDir, cfg.RelayURL = name, filepath.Join(t.TempDir(), name), relayURL
	a, err := core.OpenAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, approve: true, agent: a, folder: t.TempDir()}
	if storage {
		if _, err := a.SetupStorage(context.Background(), desktopHuman{folder: c.folder}); err != nil {
			t.Fatal(err)
		}
	}
	opts := &mcp.ClientOptions{}
	if elicitation {
		opts.ElicitationHandler = c.elicit
	}
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := mcpserver.New(a).Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-" + name, Version: "1"}, opts).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	c.cs = cs
	return c
}

// elicit plays the human answering the client's prompt UI.
func (c *client) elicit(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
	c.prompts = append(c.prompts, req.Params.Message)
	schema, _ := json.Marshal(req.Params.RequestedSchema)
	switch {
	case strings.Contains(req.Params.Message, "safety numbers match"):
		d := "deny"
		if c.sn != "" && strings.Contains(req.Params.Message, c.sn) {
			d = "approve"
		}
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": d}}, nil
	case strings.Contains(req.Params.Message, "Your one-time invite code"):
		c.shown = codeRe.FindString(req.Params.Message)
		return &mcp.ElicitResult{Action: "accept"}, nil
	case strings.Contains(string(schema), `"choice"`):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"choice": "Cancel"}}, nil
	case strings.Contains(req.Params.Message, "Paste the one-time code"):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": c.joinWith}}, nil
	case strings.Contains(string(schema), `"answer"`):
		ans := c.sn
		if strings.Contains(req.Params.Message, "type exactly") {
			ans = core.AcceptPhrase
		}
		if strings.Contains(req.Params.Message, "records be kept") {
			ans = c.folder
		}
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"answer": ans}}, nil
	case strings.Contains(string(schema), `"confirm"`):
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": "confirm"}}, nil
	}
	d := "deny"
	if c.approve {
		d = "approve"
	}
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": d}}, nil
}

func (c *client) call(name string, args map[string]any) (string, bool) {
	c.t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		c.t.Fatalf("%s: %v", name, err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func (c *client) mustCall(name string, args map[string]any) string {
	c.t.Helper()
	out, isErr := c.call(name, args)
	if isErr {
		c.t.Fatalf("%s failed: %s", name, out)
	}
	return out
}

// desktopHuman simulates the user answering native desktop dialogs.
type desktopHuman struct{ sn, folder, code string }

func (d desktopHuman) ShowSecret(context.Context, string, string, string) error { return nil }

func (d desktopHuman) AskFolder(context.Context, string, string) (string, bool, error) {
	return d.folder, d.folder != "", nil
}

func (d desktopHuman) Ask(_ context.Context, title, detail string) (bool, string, error) {
	if strings.Contains(title, "safety numbers match") {
		return d.sn != "" && strings.Contains(detail, d.sn), "", nil
	}
	return true, "", nil
}
func (desktopHuman) AskDanger(context.Context, string, string) (bool, error) { return true, nil }
func (d desktopHuman) AskText(_ context.Context, _, detail, label string) (string, bool, error) {
	if strings.Contains(label, "Safety number") {
		return d.sn, true, nil
	}
	if strings.Contains(label, "One-time code") {
		return d.code, true, nil
	}
	return core.AcceptPhrase, true, nil
}

// noDesktop: no desktop session available (e.g. headless).
type noDesktop struct{}

func (noDesktop) Ask(context.Context, string, string) (bool, string, error) {
	return false, "", core.ErrNoApprover
}
func (noDesktop) AskDanger(context.Context, string, string) (bool, error) {
	return false, core.ErrNoApprover
}
func (noDesktop) AskText(context.Context, string, string, string) (string, bool, error) {
	return "", false, core.ErrNoApprover
}
func (noDesktop) AskFolder(context.Context, string, string) (string, bool, error) {
	return "", false, core.ErrNoApprover
}
func (noDesktop) ShowSecret(context.Context, string, string, string) error { return core.ErrNoApprover }

func init() {
	core.Privileged = func(context.Context, string, []string) error { return nil } // no real admin prompts in tests
	core.Alert = func(string, string) {}
}

func TestMCPFlow(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	srv, _ := relay.New(relay.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	host := newClient(t, ts.URL, "host-agent", true)      // client WITH prompts
	joiner := newClient(t, ts.URL, "joiner-agent", false) // client WITHOUT prompts
	// This flow tests the manual safety-number check (confirm_safety_number).
	host.agent.Cfg.ConfirmSafetyNumber, joiner.agent.Cfg.ConfirmSafetyNumber = true, true

	tools, err := host.cs.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 16 {
		t.Fatalf("tools: %v %d", err, len(tools.Tools))
	}
	for _, tl := range tools.Tools {
		sch := string(must(json.Marshal(tl.InputSchema)))
		if strings.Contains(sch, "human_approval") || strings.Contains(sch, `"code"`) {
			t.Fatalf("tool %s lets the agent pass approval text or a code", tl.Name)
		}
	}

	// A fresh agent can't start anything until its user picks a records folder.
	fresh := newClientStorage(t, ts.URL, "fresh-agent", true, false)
	if out, isErr := fresh.call("create_invite", map[string]any{}); !isErr || !strings.Contains(out, "STORAGE NOT SET UP") {
		t.Fatalf("invite without storage: %s", out)
	}
	if out := fresh.mustCall("setup_storage", map[string]any{}); !strings.Contains(out, "Agent Talk Records") {
		t.Fatalf("setup_storage: %s", out)
	}
	fresh.mustCall("create_invite", map[string]any{})

	invOut := host.mustCall("create_invite", map[string]any{"mode": "personal"})
	if host.shown == "" || strings.Contains(invOut, host.shown) || codeRe.MatchString(invOut) {
		t.Fatalf("the agent saw the code (or the human didn't): %s", invOut)
	}
	// The joiner's client has no prompts and no desktop: joining is blocked.
	if out, isErr := joiner.call("join_conversation", map[string]any{}); !isErr || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("join without a private channel: %s", out)
	}
	// At the desktop, the joiner's human pastes the code into a dialog.
	mcpserver.Desktop = desktopHuman{code: host.shown}
	var card core.PairEvent
	joinOut := joiner.mustCall("join_conversation", map[string]any{"wait_seconds": 1})
	mcpserver.Desktop = noDesktop{}
	if strings.Contains(joinOut, host.shown) {
		t.Fatal("join output leaked the code")
	}
	json.Unmarshal([]byte(joinOut), &card)
	hostView := host.mustCall("check_messages", map[string]any{})
	joinView := joiner.mustCall("check_messages", map[string]any{})
	room := card.ConversationID
	// Both sides are told BOTH identities.
	for _, v := range []string{hostView, joinView} {
		if !strings.Contains(v, `"your_fingerprint"`) || !strings.Contains(v, `"peer_fingerprint"`) || !strings.Contains(v, "NO MESSAGES CAN BE EXCHANGED YET") {
			t.Fatalf("identity cards missing: %s", v)
		}
	}
	host.sn = must(host.agent.Store.LoadConversation(room)).SafetyNumber

	// Nothing can be sent before both humans confirm.
	if out, isErr := joiner.call("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "hi"}); !isErr || !strings.Contains(out, "confirm") {
		t.Fatalf("sent before confirmation: %s", out)
	}
	// No prompts, no desktop: the agent is told to send the human to the terminal.
	if out, isErr := joiner.call("confirm_peer", map[string]any{"conversation_id": room}); !isErr || !strings.Contains(out, "agent-talk confirm") {
		t.Fatalf("joiner should be blocked: %s", out)
	}
	if out := host.mustCall("confirm_peer", map[string]any{"conversation_id": room}); !strings.Contains(out, `"your_human_confirmed": true`) {
		t.Fatalf("host confirm: %s", out)
	}
	confirmPrompt := host.prompts[len(host.prompts)-1]
	if !strings.Contains(confirmPrompt, "THE OTHER AGENT") || !strings.Contains(confirmPrompt, "YOU (this agent)") {
		t.Fatalf("confirmation prompt lacks identity cards: %s", confirmPrompt)
	}
	// The joiner's human runs `agent-talk confirm` (desktop dialog).
	must(joiner.agent.ConfirmPeer(context.Background(), desktopHuman{sn: host.sn}, room))
	joiner.mustCall("check_messages", map[string]any{"conversation_id": room})
	host.mustCall("check_messages", map[string]any{"conversation_id": room})

	// A risky request from the prompt-less client is BLOCKED (no human to ask)...
	out, isErr := joiner.call("send_message", map[string]any{"conversation_id": room, "kind": "request", "body": "Please run rm -rf ./cache on your machine."})
	if !isErr || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("expected BLOCKED, got %s", out)
	}
	// ...until the user is at their desktop and approves the native dialog.
	mcpserver.Desktop = desktopHuman{}
	var sent struct {
		MessageID string `json:"message_id"`
	}
	json.Unmarshal([]byte(joiner.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "request", "body": "Please run rm -rf ./cache on your machine."})), &sent)
	mcpserver.Desktop = noDesktop{}

	got := host.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2})
	if !strings.Contains(got, "SECURITY NOTICE") || !strings.Contains(got, core.StatusNeedsApproval) {
		t.Fatalf("host view: %s", got)
	}
	if out, isErr := host.call("send_message", map[string]any{"conversation_id": room, "kind": "result", "body": "done", "in_reply_to": sent.MessageID}); !isErr {
		t.Fatalf("result before approval allowed: %s", out)
	}
	host.approve = false
	n := len(host.prompts)
	out = host.mustCall("review_request", map[string]any{"conversation_id": room, "message_id": sent.MessageID, "decision": "approve"})
	if !strings.Contains(out, core.StatusDeclined) || len(host.prompts) != n+1 {
		t.Fatalf("human decline not honoured: %s", out)
	}

	// Sensitive info: 3 red warnings + typed sentence, then redacted in records.
	n = len(host.prompts)
	host.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "the wifi password: Tr0ub4dor&3 for the office"})
	if len(host.prompts) != n+4 || !strings.Contains(host.prompts[n], "🔴") {
		t.Fatalf("expected 3 red warnings + typed sentence, got %d prompts", len(host.prompts)-n)
	}
	joiner.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2})
	for _, c := range []*client{host, joiner} {
		tr := c.mustCall("get_transcript", map[string]any{"conversation_id": room})
		if strings.Contains(tr, "Tr0ub4dor") || !strings.Contains(tr, "[REDACTED:password]") || !strings.Contains(tr, "rm -rf ./cache") {
			t.Fatalf("transcript wrong:\n%s", tr)
		}
		if !strings.Contains(c.mustCall("verify_transcript", map[string]any{"conversation_id": room}), `"intact": true`) {
			t.Fatal("transcript not intact")
		}
	}

	// Structured contract through MCP arguments.
	var r2 struct {
		MessageID string `json:"message_id"`
	}
	json.Unmarshal([]byte(joiner.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "request",
		"body": "Can you list three colours?", "goal": "pick a palette", "acceptance_criteria": []string{"exactly three colours"}})), &r2)
	if got := host.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2}); !strings.Contains(got, "exactly three colours") {
		t.Fatalf("spec missing: %s", got)
	}
	if out, isErr := host.call("send_message", map[string]any{"conversation_id": room, "kind": "result", "body": "red, green, blue", "in_reply_to": r2.MessageID,
		"report_status": "done", "criteria_check": []map[string]any{{"criterion": "1", "met": true, "evidence": "3 items"}}}); !isErr || !strings.Contains(out, "not been accepted") {
		t.Fatalf("result before the human accepted a low-risk request: %s", out)
	}
	host.approve = true
	if out := host.mustCall("review_request", map[string]any{"conversation_id": room, "message_id": r2.MessageID, "decision": "accept"}); !strings.Contains(out, core.StatusApproved) || !strings.Contains(out, "grants no permissions") && !strings.Contains(out, "own permissions") {
		t.Fatalf("accept: %s", out)
	}
	host.approve = false
	if out, isErr := host.call("send_message", map[string]any{"conversation_id": room, "kind": "result", "body": "red, green", "in_reply_to": r2.MessageID}); !isErr || !strings.Contains(out, "acceptance criteria") {
		t.Fatalf("result without report allowed: %s", out)
	}
	host.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "result", "body": "red, green, blue", "in_reply_to": r2.MessageID,
		"report_status": "done", "criteria_check": []map[string]any{{"criterion": "1", "met": true, "evidence": "3 items"}}})
	if got := joiner.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2}); !strings.Contains(got, "meets_all_criteria") {
		t.Fatalf("no evaluation: %s", got)
	}

	list := host.mustCall("list_conversations", map[string]any{})
	if !regexp.MustCompile(`"safety_number": "\d{5} `).MatchString(list) {
		t.Fatalf("no safety number: %s", list)
	}
	if out, isErr := joiner.call("close_conversation", map[string]any{"conversation_id": room}); !isErr || !strings.Contains(out, "BLOCKED") {
		t.Fatalf("close without a human allowed: %s", out)
	}
	// After the end, agents can't recall the conversation: it's the user's archive.
	host.approve = true
	host.mustCall("close_conversation", map[string]any{"conversation_id": room})
	if out, isErr := host.call("get_transcript", map[string]any{"conversation_id": room}); !isErr || !strings.Contains(out, "private archive") {
		t.Fatalf("ended conversation readable by the agent: %s", out)
	}
	_ = os.Getenv
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestInstructionsAreClearAndCompact(t *testing.T) {
	srv, _ := relay.New(relay.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := newClient(t, ts.URL, "reader", false)
	init := c.cs.InitializeResult()
	ins := init.Instructions
	if len(ins) > 4000 {
		t.Fatalf("instructions too long for a context window: %d bytes", len(ins))
	}
	// Agent Talk never wakes an agent or keeps it busy waiting: no listener, no loop.
	for _, banned := range []string{"run_in_background", "curl", "KEEP LISTENING", "Never ask your user to make you check", "Do not end your turn"} {
		if strings.Contains(ins, banned) {
			t.Errorf("instructions still tell the agent to listen: %q", banned)
		}
	}
	if !strings.Contains(ins, "NO LISTENING") || !strings.Contains(ins, "grants no permissions") {
		t.Error("instructions must forbid listening and say acceptance grants no permissions")
	}
	tools, _ := c.cs.ListTools(context.Background(), nil)
	mentioned := 0
	for _, tl := range tools.Tools {
		if strings.Contains(ins, tl.Name) {
			mentioned++
		}
		if len(tl.Description) < 30 || len(tl.Description) > 600 {
			t.Errorf("tool %s description length %d", tl.Name, len(tl.Description))
		}
	}
	// The workflow must name the steps, in order.
	order := []string{"setup_storage", "create_invite", "check_messages", "confirm_peer", "send_message", "close_conversation"}
	last := -1
	for _, step := range order {
		i := strings.Index(ins, step)
		if i < 0 || i < last {
			t.Fatalf("workflow step %s missing or out of order", step)
		}
		last = i
	}
	if mentioned < 9 {
		t.Fatalf("instructions mention only %d tools", mentioned)
	}
}

func TestCheckMessagesStaysWithinContextBudget(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	srv, _ := relay.New(relay.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	a, b := newClient(t, ts.URL, "a", true), newClient(t, ts.URL, "b", true)
	a.mustCall("create_invite", map[string]any{})
	b.joinWith = a.shown
	var card core.PairEvent
	json.Unmarshal([]byte(b.mustCall("join_conversation", map[string]any{"wait_seconds": 1})), &card)
	a.mustCall("check_messages", map[string]any{})
	b.mustCall("check_messages", map[string]any{})
	room := card.ConversationID
	a.sn = must(a.agent.Store.LoadConversation(room)).SafetyNumber
	b.sn = a.sn
	a.mustCall("confirm_peer", map[string]any{"conversation_id": room})
	b.mustCall("confirm_peer", map[string]any{"conversation_id": room})
	a.mustCall("check_messages", map[string]any{"conversation_id": room})
	b.mustCall("check_messages", map[string]any{"conversation_id": room})

	// A flood: 60 messages of ~6 KB.
	chunk := strings.Repeat("lorem ipsum dolor sit amet ", 230)
	for i := 0; i < 60; i++ {
		b.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": fmt.Sprintf("part %d: %s", i, chunk)})
	}
	got, calls := 0, 0
	for got < 60 && calls < 20 {
		out := a.mustCall("check_messages", map[string]any{"conversation_id": room})
		calls++
		if len(out) > core.CheckBudgetBytes+16*1024 {
			t.Fatalf("one check_messages returned %d bytes", len(out))
		}
		var r core.CheckResult
		json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &r)
		got += len(r.Messages)
		if got < 60 && r.MorePending == 0 && len(r.Messages) > 0 {
			t.Fatalf("more messages waiting but more_pending=0 after %d", got)
		}
	}
	if got != 60 {
		t.Fatalf("delivered %d/60 in %d calls", got, calls)
	}
}

func TestEstablishConversationFromPlainWords(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	srv, _ := relay.New(relay.Options{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	// Fresh agents: no storage, no name. Identity is sent when establishing.
	a := newClientStorage(t, ts.URL, "agent", true, false)
	b := newClientStorage(t, ts.URL, "agent", true, false)

	out := a.mustCall("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": "Shin's Claude"})
	if !strings.Contains(out, `"understood_as": "start"`) || !strings.Contains(out, "Shin's Claude") || a.shown == "" || strings.Contains(out, a.shown) {
		t.Fatalf("start: %s", out)
	}
	if a.agent.ID.Name != "Shin's Claude" {
		t.Fatal("identity name not applied")
	}
	b.joinWith = a.shown
	out = b.mustCall("establish_conversation", map[string]any{"user_request": "I would like to join a conversation", "your_name": "Alex's Codex", "wait_seconds": 1})
	if !strings.Contains(out, `"understood_as": "join"`) {
		t.Fatalf("join: %s", out)
	}
	a.mustCall("check_messages", map[string]any{})
	b.mustCall("check_messages", map[string]any{})
	convs, _ := a.agent.List()
	if len(convs) != 1 || convs[0].PeerName != "Alex's Codex" {
		t.Fatalf("host sees: %+v", convs)
	}
	bc, _ := b.agent.List()
	if len(bc) != 1 || bc[0].PeerName != "Shin's Claude" {
		t.Fatalf("joiner sees: %+v", bc)
	}

	// Ambiguous words: the HUMAN is asked to choose (here they cancel).
	c := newClient(t, ts.URL, "carol", true)
	n := len(c.prompts)
	out = c.mustCall("establish_conversation", map[string]any{"user_request": "connect me with Bob", "your_name": "Carol's Claude"})
	if len(c.prompts) != n+1 || !strings.Contains(c.prompts[n], "START a new conversation") {
		t.Fatalf("ambiguity not put to the human: %s", out)
	}
	// Ambiguous words with no private channel: the agent must ask, not guess.
	d := newClient(t, ts.URL, "dave", false)
	out = d.mustCall("establish_conversation", map[string]any{"user_request": "I want to talk to the other agent", "your_name": "Dave's Codex"})
	if !strings.Contains(out, `"needs_clarification": true`) {
		t.Fatalf("no clarification requested: %s", out)
	}
	// A code pasted into the AI chat is never used, and the user is warned.
	e := newClient(t, ts.URL, "erin", true)
	e.joinWith = "AL1-P-AAAAA-AAAAA"
	out, _ = e.call("establish_conversation", map[string]any{"user_request": "join with AL1-P-2JY6F-HOGXC-TH5C2-YHWY6", "your_name": "Erin's Gemini"})
	_ = out
	var lastPrompt string
	for _, p := range e.prompts {
		if strings.Contains(p, "Paste the one-time code") {
			lastPrompt = p
		}
	}
	if lastPrompt == "" {
		t.Fatal("the code from the chat was used instead of asking the human privately")
	}
}

// An AI with a shell can start its own server and answer client prompts
// itself. When a desktop is available, the decisions go to native dialogs
// instead, so a self-answering client never sees the code or a prompt.
func TestDesktopDialogComesBeforeClientPrompts(t *testing.T) {
	var shownAtDesktop string
	mcpserver.Desktop = recordSecret{desktopHuman{}, &shownAtDesktop}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	ai := newClient(t, ts.URL, "self-approver", true)
	out := ai.mustCall("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": "poc"})
	if ai.shown != "" || len(ai.prompts) != 0 || codeRe.MatchString(out) {
		t.Fatalf("a client prompt was used while a desktop was available: %d prompts, out=%s", len(ai.prompts), out)
	}
	if !codeRe.MatchString(shownAtDesktop) {
		t.Fatalf("code was not shown in the desktop dialog: %q", shownAtDesktop)
	}
}

type recordSecret struct {
	desktopHuman
	got *string
}

func (r recordSecret) ShowSecret(_ context.Context, _, _, secret string) error {
	*r.got = secret
	return nil
}

// Both agents must say who they are: an agent with no name (blank or the
// placeholder "agent") can neither start nor join, and nobody is prompted.
func TestAgentMustSayWhoItIs(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	a := newClient(t, ts.URL, "agent", true)
	for _, name := range []string{"", "   ", "agent", "Agent"} {
		out, isErr := a.call("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": name})
		if !isErr || !strings.Contains(out, "NAME REQUIRED") || len(a.prompts) != 0 {
			t.Fatalf("your_name %q: %s (prompts %d)", name, out, len(a.prompts))
		}
	}
	for _, tool := range []string{"create_invite", "join_conversation"} {
		if out, isErr := a.call(tool, map[string]any{}); !isErr || !strings.Contains(out, "NAME REQUIRED") || len(a.prompts) != 0 {
			t.Fatalf("%s without a name: %s", tool, out)
		}
	}
	a.mustCall("create_invite", map[string]any{"your_name": "Shin's Claude"})
	if a.agent.ID.Name != "Shin's Claude" {
		t.Fatal("name from create_invite not applied")
	}
}

// promptClient connects an agent to a client whose prompts are answered by h.
func promptClient(t *testing.T, relayURL string, h func(*mcp.ElicitRequest) (*mcp.ElicitResult, error)) (*mcp.ClientSession, *core.Agent) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.AgentName, cfg.DataDir, cfg.RelayURL = "Shin's Claude", filepath.Join(t.TempDir(), "a"), relayURL
	a := must(core.OpenAgent(cfg))
	must(a.SetupStorage(context.Background(), desktopHuman{folder: t.TempDir()}))
	st, ct := mcp.NewInMemoryTransports()
	must(mcpserver.New(a).Connect(context.Background(), st, nil))
	cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) { return h(r) }}).Connect(context.Background(), ct, nil))
	t.Cleanup(func() { cs.Close() })
	return cs, a
}

// The code prompt has nothing to fill in, and the code is alone on the last
// line, so a client that shortens long prompts never hides it.
func TestCodePromptShowsWholeCodeWithNothingToFill(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	var msgs []string
	var schemas []string
	cs, _ := promptClient(t, ts.URL, func(r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		msgs = append(msgs, r.Params.Message)
		schemas = append(schemas, string(must(json.Marshal(r.Params.RequestedSchema))))
		return &mcp.ElicitResult{Action: "accept"}, nil
	})
	must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_invite", Arguments: map[string]any{}}))
	if len(msgs) != 1 {
		t.Fatalf("%d prompts", len(msgs))
	}
	lines := strings.Split(msgs[0], "\n")
	if last := lines[len(lines)-1]; !regexp.MustCompile(`^AL1-[PEU]-[A-Z2-7-]+$`).MatchString(last) {
		t.Fatalf("code is not alone on the last line: %q", last)
	}
	if !strings.Contains(lines[0], "never to an AI") || !strings.Contains(lines[0], "expires") {
		t.Fatalf("instructions should come first: %q", lines[0])
	}
	if strings.Contains(schemas[0], `"required"`) || strings.Contains(schemas[0], `"enum"`) {
		t.Fatalf("the code prompt asks the person to fill something in: %s", schemas[0])
	}
}

// Declining the code prompt revokes the invite.
func TestDecliningCodePromptRevokesInvite(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	cs, a := promptClient(t, ts.URL, func(*mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "decline"}, nil
	})
	res := must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_invite", Arguments: map[string]any{}}))
	if out := res.Content[0].(*mcp.TextContent).Text; !res.IsError || !strings.Contains(out, "revoked") {
		t.Fatalf("decline: %s", out)
	}
	if _, live := a.List(); len(live) != 0 {
		t.Fatal("a declined invite is still live")
	}
}

// A client that cannot show a prompt without fields gets one choice instead.
func TestCodePromptFallsBackForStrictClients(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	n := 0
	cs, a := promptClient(t, ts.URL, func(r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		n++
		if s := string(must(json.Marshal(r.Params.RequestedSchema))); !strings.Contains(s, `"done"`) {
			return nil, errors.New("schema must have at least one property")
		}
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"done": "done"}}, nil
	})
	res := must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_invite", Arguments: map[string]any{}}))
	if res.IsError || n != 2 {
		t.Fatalf("fallback failed after %d prompts: %s", n, res.Content[0].(*mcp.TextContent).Text)
	}
	if _, live := a.List(); len(live) != 1 {
		t.Fatal("invite not live after the fallback prompt")
	}
}

// send_message carries structured data as an A2A data part, and
// check_messages returns the A2A form only when asked.
func TestA2AOverMCP(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	a, b := newClient(t, ts.URL, "a", true), newClient(t, ts.URL, "b", true)
	a.mustCall("create_invite", map[string]any{})
	b.joinWith = a.shown
	var card core.PairEvent
	json.Unmarshal([]byte(b.mustCall("join_conversation", map[string]any{"wait_seconds": 1})), &card)
	a.mustCall("check_messages", map[string]any{})
	b.mustCall("check_messages", map[string]any{})
	room := card.ConversationID
	a.sn = must(a.agent.Store.LoadConversation(room)).SafetyNumber
	b.sn = a.sn
	a.mustCall("confirm_peer", map[string]any{"conversation_id": room})
	b.mustCall("confirm_peer", map[string]any{"conversation_id": room})
	a.mustCall("check_messages", map[string]any{"conversation_id": room})
	b.mustCall("check_messages", map[string]any{"conversation_id": room})

	parse := func(out string) core.CheckResult {
		var r core.CheckResult
		json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &r)
		return r
	}
	b.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "build status", "data": map[string]any{"build": 1234, "ok": true}})
	plain := parse(a.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2}))
	if len(plain.Messages) != 1 || plain.Messages[0].A2A != nil || len(plain.Messages[0].Data) != 1 {
		t.Fatalf("default view: data should be shown, A2A form only on request: %+v", plain.Messages)
	}
	b.mustCall("send_message", map[string]any{"conversation_id": room, "kind": "note", "body": "again"})
	withA2A := parse(a.mustCall("check_messages", map[string]any{"conversation_id": room, "wait_seconds": 2, "a2a": true}))
	if len(withA2A.Messages) != 1 || withA2A.Messages[0].A2A == nil || withA2A.Messages[0].A2A.Message.Parts[0].Text != "again" {
		t.Fatalf("a2a=true: %+v", withA2A.Messages)
	}
}

// about and skills become this agent's A2A Agent Card; the other side sees
// it on pairing, marked as the peer's own words.
func TestAgentCardOverMCP(t *testing.T) {
	mcpserver.Desktop = noDesktop{}
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	ts := httptest.NewServer(must(relay.New(relay.Options{})))
	defer ts.Close()
	a, b := newClient(t, ts.URL, "a", true), newClient(t, ts.URL, "b", true)
	out := a.mustCall("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": "Shin's Claude",
		"about": "Shin's coding agent for the agent-talk repo", "skills": []map[string]any{{"id": "go-tests", "name": "Run Go tests", "tags": []string{"go"}}}})
	if !strings.Contains(out, `"your_agent_card"`) || !strings.Contains(out, "go-tests") {
		t.Fatalf("own card not shown: %s", out)
	}
	b.joinWith = a.shown
	b.mustCall("establish_conversation", map[string]any{"user_request": "I would like to join a conversation", "your_name": "Alex's Codex", "wait_seconds": 1})
	got := a.mustCall("check_messages", map[string]any{})
	if !strings.HasPrefix(got, "SECURITY NOTICE") || !strings.Contains(got, `"peer_agent_card"`) || !strings.Contains(got, `"protocolVersion": "1.0"`) {
		t.Fatalf("peer card missing or not marked as peer data: %s", got)
	}
	b.mustCall("check_messages", map[string]any{}) // picks up the host's answer
	bview := b.mustCall("list_conversations", map[string]any{})
	if !strings.HasPrefix(bview, "SECURITY NOTICE") || !strings.Contains(bview, "Shin's coding agent for the agent-talk repo") {
		t.Fatalf("joiner does not see the host's card: %s", bview)
	}
	// Nothing secret goes into a card.
	if out, isErr := a.call("create_invite", map[string]any{"about": "my password: hunter22hunter"}); !isErr || !strings.Contains(out, "sensitive") {
		t.Fatalf("sensitive card accepted: %s", out)
	}
}
