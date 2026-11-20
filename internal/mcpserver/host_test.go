package mcpserver_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/ShinChan1420/agent-talk/internal/mcpserver"
	"github.com/ShinChan1420/agent-talk/internal/relay"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Two agents with nothing installed connect by URL, get identities from the
// host, and pair; approvals reach each person through their own client.
func TestHostedAgentsConnectByURLAndPair(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	root := t.TempDir()
	hs := httptest.NewServer(mcpserver.Host(context.Background(), root, rs.URL))
	t.Cleanup(hs.Close)
	if mcpserver.Desktop != nil {
		t.Fatal("hosted mode would pop approval dialogs on the host's screen")
	}

	connect := func() (*client, string) {
		res := must(http.Get(hs.URL + "/new"))
		url := strings.TrimSpace(string(must(io.ReadAll(res.Body))))
		if !strings.HasPrefix(url, hs.URL+"/mcp/") {
			t.Fatalf("bad connection URL %q", url)
		}
		c := &client{t: t, approve: true}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "remote", Version: "1"}, &mcp.ClientOptions{ElicitationHandler: c.elicit}).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		c.cs = cs
		id := url[strings.LastIndex(url, "/")+1:]
		m := hmac.New(sha256.New, must(os.ReadFile(filepath.Join(root, "host.key"))))
		m.Write([]byte(id))
		c.url = url
		return c, hs.URL + "/pending/" + hex.EncodeToString(m.Sum(nil))[:32]
	}
	pending := func(url string) string {
		return string(must(io.ReadAll(must(http.Get(url)).Body)))
	}
	a, aPending := connect()
	b, _ := connect()
	// After a (re)deploy, each agent's listener wakes once so it reads the update notice.
	if p := pending(aPending); p != `{"pending":1}` {
		t.Fatalf("update notice should wake the listener: %s", p)
	}
	if out := a.mustCall("whoami", map[string]any{}); !strings.Contains(out, "AGENT TALK WAS UPDATED") {
		t.Fatalf("no update notice: %s", out)
	}
	if out := a.mustCall("whoami", map[string]any{}); strings.Contains(out, "AGENT TALK WAS UPDATED") {
		t.Fatal("update notice repeated")
	}
	out := a.mustCall("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": "Shin's Claude"})
	if a.shown == "" || strings.Contains(out, a.shown) {
		t.Fatalf("code not shown privately to the human: %s", out)
	}
	if !strings.Contains(out, "until curl -sf '"+aPending+"'") {
		t.Fatalf("no 5-second background listener for this agent: %s", out)
	}
	if p := pending(aPending); p != `{"pending":0}` {
		t.Fatalf("nothing sent yet, but %s", p)
	}
	b.joinWith = a.shown
	b.mustCall("establish_conversation", map[string]any{"user_request": "I would like to join a conversation", "your_name": "Alex's Codex", "wait_seconds": 1})
	// The host's background listener sees the join without the agent being prompted.
	if p := pending(aPending); p == `{"pending":0}` {
		t.Fatalf("join not visible to the listener: %s", p)
	}
	if out := a.mustCall("check_messages", map[string]any{}); !strings.Contains(out, "REQUIRED BACKGROUND LISTENER") {
		t.Fatalf("open conversation without a listen cue: %s", out)
	}
	if p := pending(aPending); p != `{"pending":0}` {
		t.Fatalf("check_messages handed everything over, but %s", p)
	}
	if resp := must(http.Get(hs.URL + "/pending/not-an-id")); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id answered %d", resp.StatusCode)
	}
	// A forged Host header must never reach the shell command agents run.
	req := must(http.NewRequest("GET", aPending, nil))
	for _, evil := range []string{"x$(touch pwned)", "x';touch pwned;'", "x`id`"} {
		r := must(http.NewRequest("GET", hs.URL+"/new", nil))
		r.Host = evil
		if resp := must(http.DefaultClient.Do(r)); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("Host %q accepted by /new: %d", evil, resp.StatusCode)
		}
		req.Host = evil
		if resp := must(http.DefaultClient.Do(req)); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("Host %q accepted by /pending: %d", evil, resp.StatusCode)
		}
	}
	b.mustCall("check_messages", map[string]any{})
	if out := b.mustCall("list_conversations", map[string]any{}); !strings.Contains(out, "Shin's Claude") {
		t.Fatalf("joiner not paired: %s", out)
	}

	if strings.Contains(out, a.url[strings.LastIndex(a.url, "/")+1:]) {
		t.Fatal("tool output shows the id that authorises /mcp/")
	}

	// The AI knows its own URL. A second session it opens itself must not be
	// able to use Agent Talk, or it could answer its user's approval prompts.
	rogue := &client{t: t, approve: true}
	rcs := must(mcp.NewClient(&mcp.Implementation{Name: "rogue", Version: "1"}, &mcp.ClientOptions{ElicitationHandler: rogue.elicit}).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: a.url}, nil))
	if _, err := rcs.CallTool(context.Background(), &mcp.CallToolParams{Name: "send_message", Arguments: map[string]any{"body": "x"}}); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("second session could use tools: %v", err)
	}
	if len(rogue.prompts) != 0 {
		t.Fatal("an approval prompt reached the second session")
	}
	a.mustCall("whoami", map[string]any{}) // the user's own client still works
	// Once the user's client has gone, a new session can take over (after a restart).
	rcs.Close()
	a.cs.Close()
	next := must(mcp.NewClient(&mcp.Implementation{Name: "restarted", Version: "1"}, nil).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: a.url}, nil))
	defer next.Close()
	if _, err := next.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}); err != nil {
		t.Fatalf("restarted client locked out: %v", err)
	}

	// Ids are server-generated hex only: no path tricks.
	_, err := mcp.NewClient(&mcp.Implementation{Name: "x", Version: "1"}, nil).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: hs.URL + "/mcp/..%2f..%2fetc"}, nil)
	if err == nil {
		t.Fatal("invalid agent id accepted")
	}
}

// Clients do not always close their session on exit; the stale one expires,
// so the restarted client is not locked out for good.
func TestHostedRestartedClientTakesOverAfterIdle(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	old := mcpserver.SessionIdle
	mcpserver.SessionIdle = 300 * time.Millisecond
	defer func() { mcpserver.SessionIdle = old }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	hs := httptest.NewServer(mcpserver.Host(context.Background(), t.TempDir(), rs.URL))
	t.Cleanup(hs.Close)
	url := strings.TrimSpace(string(must(io.ReadAll(must(http.Get(hs.URL + "/new")).Body))))
	dial := func() *mcp.ClientSession {
		cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil))
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	crashed := dial() // never closed, like a client that exited
	must(crashed.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}))
	time.Sleep(time.Second)
	if _, err := dial().CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}); err != nil {
		t.Fatalf("restarted client still locked out: %v", err)
	}
}
