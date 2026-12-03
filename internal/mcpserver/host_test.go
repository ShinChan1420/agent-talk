package mcpserver_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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
	hs := httptest.NewServer(mcpserver.Host(hostCtx(t), root, rs.URL))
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
		key := must(os.ReadFile(filepath.Join(root, "host.key")))
		// The listener URL 1.0.0 gave to agents must no longer answer.
		old := hmac.New(sha256.New, key)
		old.Write([]byte(id))
		if r := must(http.Get(hs.URL + "/pending/" + hex.EncodeToString(old.Sum(nil))[:32])); r.StatusCode != http.StatusNotFound {
			t.Fatalf("1.0.0 listener URL still answers: %d", r.StatusCode)
		}
		m := hmac.New(sha256.New, key)
		m.Write([]byte("agent-talk/pending/v2|" + id))
		c.url = url
		return c, hs.URL + "/pending/" + hex.EncodeToString(m.Sum(nil))[:32]
	}
	pending := func(url string) string {
		return string(must(io.ReadAll(must(http.Get(url)).Body)))
	}
	a, aPending := connect()
	b, _ := connect()
	// After a (re)deploy the update notice waits for the agent's next tool call; it never wakes anything.
	if p := pending(aPending); p != `{"pending":0}` {
		t.Fatalf("update notice must not bump the human-facing count: %s", p)
	}
	if out := a.mustCall("whoami", map[string]any{}); !strings.Contains(out, "AGENT TALK WAS UPDATED") {
		t.Fatalf("no update notice: %s", out)
	}
	out0 := a.mustCall("whoami", map[string]any{})
	if strings.Contains(out0, "AGENT TALK WAS UPDATED") {
		t.Fatal("update notice repeated")
	}
	// First-time setup: whoami gives one client rule for the tools, and never
	// a listener or the human-only inbox URL.
	var who struct {
		Setup struct {
			Rules []string `json:"claude_code_allow_rules"`
		} `json:"client_setup"`
	}
	json.Unmarshal([]byte(out0), &who)
	if len(who.Setup.Rules) != 1 || who.Setup.Rules[0] != "mcp__agent-talk" {
		t.Fatalf("client setup rules: %v", who.Setup.Rules)
	}
	if strings.Contains(out0, aPending) || strings.Contains(out0, "curl -sf") || strings.Contains(out0, "\"listen\"") {
		t.Fatalf("whoami must give the agent no listener and no inbox URL: %s", out0)
	}
	out := a.mustCall("establish_conversation", map[string]any{"user_request": "I would like to start a conversation", "your_name": "Shin's Claude"})
	if a.shown == "" || strings.Contains(out, a.shown) {
		t.Fatalf("code not shown privately to the human: %s", out)
	}
	if !slices.ContainsFunc(a.prompts, func(p string) bool { return strings.Contains(p, aPending) }) {
		t.Fatalf("inbox URL not shown privately to the human: %v", a.prompts)
	}
	if strings.Contains(out, "curl -sf") || strings.Contains(out, "\"listen\"") || strings.Contains(out, "/pending/") {
		t.Fatalf("establish_conversation must not hand the agent a listener: %s", out)
	}
	if p := pending(aPending); p != `{"pending":0}` {
		t.Fatalf("nothing sent yet, but %s", p)
	}
	// A human notifier's long poll returns as soon as the join arrives, not on a timer.
	waited := make(chan string, 1)
	t0 := time.Now()
	go func() { waited <- pending(aPending + "/wait") }()
	time.Sleep(200 * time.Millisecond)
	b.joinWith = a.shown
	b.mustCall("establish_conversation", map[string]any{"user_request": "I would like to join a conversation", "your_name": "Alex's Codex", "wait_seconds": 1})
	select {
	case p := <-waited:
		if p == `{"pending":0}` || time.Since(t0) > 10*time.Second {
			t.Fatalf("long poll: %s after %v", p, time.Since(t0))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("long poll did not return when the join arrived")
	}
	// Background reception sees the join without the agent being prompted.
	if p := pending(aPending); p == `{"pending":0}` {
		t.Fatalf("join not visible to the human-facing count: %s", p)
	}

	// The joiner finishes pairing in the background and its last pairing message can
	// land after the host's check; let it finish first so nothing is still in flight.
	b.mustCall("check_messages", map[string]any{})
	if out := a.mustCall("check_messages", map[string]any{}); strings.Contains(out, "LISTENER") || strings.Contains(out, "\"listen\"") {
		t.Fatalf("check_messages must not tell the agent to keep listening: %s", out)
	}
	if p := pending(aPending); p != `{"pending":0}` {
		t.Fatalf("check_messages handed everything over, but %s", p)
	}
	if resp := must(http.Get(hs.URL + "/pending/not-an-id")); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown id answered %d", resp.StatusCode)
	}
	// A forged Host header must never reach a URL handed to the person.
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
	hs := httptest.NewServer(mcpserver.Host(hostCtx(t), t.TempDir(), rs.URL))
	t.Cleanup(hs.Close)
	url := strings.TrimSpace(string(must(io.ReadAll(must(http.Get(hs.URL + "/new")).Body))))
	dial := func() *mcp.ClientSession {
		cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil))
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	crashed := dial() // never closed, like a client that exited
	first := must(crashed.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}))
	if strings.Contains(first.Content[0].(*mcp.TextContent).Text, "SESSION TAKEOVER") {
		t.Fatal("first client warned about a takeover")
	}
	time.Sleep(time.Second)
	next := dial()
	res, err := next.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatalf("restarted client still locked out: %v", err)
	}
	// The takeover is reported once, so the user hears about it.
	if !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "SESSION TAKEOVER") {
		t.Fatalf("takeover not reported: %v", res.Content[0].(*mcp.TextContent).Text)
	}
	again := must(next.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}))
	if strings.Contains(again.Content[0].(*mcp.TextContent).Text, "SESSION TAKEOVER") {
		t.Fatal("takeover notice repeated")
	}
}

// Only ids handed out by /new create agents, and one address cannot create
// agents without limit.
func TestHostedIDsMustBeIssuedByHost(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	old := mcpserver.NewAgentsPerHour
	mcpserver.NewAgentsPerHour = 2
	defer func() { mcpserver.NewAgentsPerHour = old }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	root := t.TempDir()
	hs := httptest.NewServer(mcpserver.Host(hostCtx(t), root, rs.URL))
	t.Cleanup(hs.Close)
	newURL := func() string {
		return strings.TrimSpace(string(must(io.ReadAll(must(http.Get(hs.URL + "/new")).Body))))
	}
	dial := func(url string) error {
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil)
		if err == nil {
			t.Cleanup(func() { cs.Close() })
		}
		return err
	}
	good := newURL()
	id := good[strings.LastIndex(good, "/")+1:]
	if len(id) != 48 {
		t.Fatalf("id %q is not signed", id)
	}
	forged := []string{strings.Repeat("a", 32), strings.Repeat("a", 48), id[:47] + string("0123456789abcdef"[(strings.IndexByte("0123456789abcdef", id[47])+1)%16])}
	for _, f := range forged {
		if dial(hs.URL+"/mcp/"+f) == nil {
			t.Fatalf("forged id %q created an agent", f)
		}
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			t.Fatalf("forged id %q left a folder", f)
		}
	}
	if err := dial(good); err != nil {
		t.Fatalf("issued id refused: %v", err)
	}
	if err := dial(good); err != nil { // reconnecting to an existing agent is not a new agent
		t.Fatalf("existing agent refused: %v", err)
	}
	if err := dial(newURL()); err != nil {
		t.Fatalf("second agent refused: %v", err)
	}
	if dial(newURL()) == nil {
		t.Fatal("third new agent from one address within the hour was allowed")
	}
}

// A hosted agent keeps the name its user chose when the host restarts.
func TestHostedAgentKeepsNameAcrossRestart(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	root := t.TempDir()
	h1 := httptest.NewServer(mcpserver.Host(hostCtx(t), root, rs.URL))
	url := strings.TrimSpace(string(must(io.ReadAll(must(http.Get(h1.URL + "/new")).Body))))
	id := url[strings.LastIndex(url, "/")+1:]
	cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil))
	// No prompts in this client: the invite is blocked, but the name is saved first.
	must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "establish_conversation",
		Arguments: map[string]any{"user_request": "I would like to start a conversation", "your_name": "Shin's Claude"}}))
	cs.Close()
	h1.Close()

	h2 := httptest.NewServer(mcpserver.Host(hostCtx(t), root, rs.URL))
	t.Cleanup(h2.Close)
	cs2 := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: h2.URL + "/mcp/" + id}, nil))
	t.Cleanup(func() { cs2.Close() })
	out := must(cs2.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})).Content[0].(*mcp.TextContent).Text
	if !strings.Contains(out, `"your_name": "Shin's Claude"`) {
		t.Fatalf("name lost across restart: %s", out)
	}
}

// hostCtx stops the host's background watchers before the test servers
// close, so no long poll keeps a test server waiting.
func hostCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

// Behind Cloudflare: URLs use the public HTTPS address, client addresses
// come from CF-Connecting-IP (only when trusted), and the listener's
// response starts at once and stays alive.
func TestHostBehindCloudflare(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	oldHB, oldWait, oldNew := mcpserver.PendingHeartbeat, mcpserver.PendingWait, mcpserver.NewAgentsPerHour
	mcpserver.PendingHeartbeat, mcpserver.PendingWait, mcpserver.NewAgentsPerHour = 50*time.Millisecond, 400*time.Millisecond, 1
	defer func() {
		mcpserver.PendingHeartbeat, mcpserver.PendingWait, mcpserver.NewAgentsPerHour = oldHB, oldWait, oldNew
	}()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	root := t.TempDir()
	const public = "https://agent-talk.example.com"
	hs := httptest.NewServer(mcpserver.HostWith(hostCtx(t), root, rs.URL, mcpserver.HostOptions{PublicURL: public, TrustCloudflare: true}))
	t.Cleanup(hs.Close)

	get := func(path, cfIP string) (*http.Response, string) {
		req := must(http.NewRequest("GET", hs.URL+path, nil))
		req.Host = "evil.example$(id)" // ignored when a public URL is set
		if cfIP != "" {
			req.Header.Set("CF-Connecting-IP", cfIP)
		}
		resp := must(http.DefaultClient.Do(req))
		defer resp.Body.Close()
		return resp, string(must(io.ReadAll(resp.Body)))
	}
	_, url := get("/new", "203.0.113.1")
	url = strings.TrimSpace(url)
	if !strings.HasPrefix(url, public+"/mcp/") {
		t.Fatalf("/new should use the public URL: %q", url)
	}
	id := url[strings.LastIndex(url, "/")+1:]
	connect := func(cfIP string, id string) error {
		hc := &http.Client{Transport: headerRT{"CF-Connecting-IP", cfIP}}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: hs.URL + "/mcp/" + id, HTTPClient: hc}, nil)
		if err == nil {
			t.Cleanup(func() { cs.Close() })
			out := must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})).Content[0].(*mcp.TextContent).Text
			if strings.Contains(out, public+"/pending/") || strings.Contains(out, "curl -sf") {
				t.Fatalf("inbox URL or a listener handed to the agent: %s", out)
			}
		}
		return err
	}
	if err := connect("203.0.113.1", id); err != nil {
		t.Fatal(err)
	}
	// One new agent per address per hour here: a second address may still create one.
	_, url2 := get("/new", "")
	if err := connect("203.0.113.2", strings.TrimSpace(url2)[strings.LastIndex(strings.TrimSpace(url2), "/")+1:]); err != nil {
		t.Fatalf("a different Cloudflare client address was refused: %v", err)
	}
	_, url3 := get("/new", "")
	if connect("203.0.113.1", strings.TrimSpace(url3)[strings.LastIndex(strings.TrimSpace(url3), "/")+1:]) == nil {
		t.Fatal("the same client address created a second agent within the hour")
	}

	// A notifier's wait: headers at once, keep-alive spaces, then the count.
	m := hmac.New(sha256.New, must(os.ReadFile(filepath.Join(root, "host.key"))))
	m.Write([]byte("agent-talk/pending/v2|" + id))
	t0 := time.Now()
	resp := must(http.Get(hs.URL + "/pending/" + hex.EncodeToString(m.Sum(nil))[:32] + "/wait"))
	first := time.Since(t0)
	body := string(must(io.ReadAll(resp.Body)))
	resp.Body.Close()
	if first > 200*time.Millisecond || !strings.HasPrefix(body, "  ") || !strings.HasSuffix(strings.TrimSpace(body), "}") {
		t.Fatalf("pending wait response: headers after %v, body %q", first, body)
	}
	var count struct{ Pending int }
	if err := json.Unmarshal([]byte(body), &count); err != nil {
		t.Fatalf("keep-alive spaces broke the JSON: %v", err)
	}
}

type headerRT struct{ k, v string }

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if h.v != "" {
		r.Header.Set(h.k, h.v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A private host: creating an agent needs the join key.
func TestHostJoinKey(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	hs := httptest.NewServer(mcpserver.HostWith(hostCtx(t), t.TempDir(), rs.URL, mcpserver.HostOptions{JoinKey: "s3cret-join-key"}))
	t.Cleanup(hs.Close)
	for _, q := range []string{"", "?key=", "?key=wrong", "?key=s3cret-join-ke"} {
		resp := must(http.Get(hs.URL + "/new" + q))
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("/new%s: %d, want 403", q, resp.StatusCode)
		}
	}
	resp := must(http.Get(hs.URL + "/new?key=s3cret-join-key"))
	body := string(must(io.ReadAll(resp.Body)))
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(body, "/mcp/") {
		t.Fatalf("/new with the key: %d %s", resp.StatusCode, body)
	}
}

// MCP event streams get ": keepalive" comments, so a proxy like Cloudflare
// never sees 100 s without bytes; MCP clients ignore them and keep working.
func TestMCPStreamsKeepAlive(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	old := mcpserver.PendingHeartbeat
	mcpserver.PendingHeartbeat = 40 * time.Millisecond
	defer func() { mcpserver.PendingHeartbeat = old }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	hs := httptest.NewServer(mcpserver.Host(hostCtx(t), t.TempDir(), rs.URL))
	t.Cleanup(hs.Close)
	url := strings.TrimSpace(string(must(io.ReadAll(must(http.Get(hs.URL + "/new")).Body))))

	// A real client (with its server-to-client stream open) is unaffected.
	cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil))
	t.Cleanup(func() { cs.Close() })
	time.Sleep(300 * time.Millisecond)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"}); err != nil {
		t.Fatalf("client broke with keep-alives on its stream: %v", err)
	}

	// The stream itself carries keep-alive comments while idle.
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`
	req := must(http.NewRequest("POST", url, strings.NewReader(init)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp := must(http.DefaultClient.Do(req))
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // only a ceiling
	defer cancel()
	get := must(http.NewRequestWithContext(ctx, "GET", url, nil))
	get.Header.Set("Accept", "text/event-stream")
	get.Header.Set("Mcp-Session-Id", sid)
	get.Header.Set("MCP-Protocol-Version", "2025-06-18")
	gresp, err := http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	defer gresp.Body.Close()
	lines, n := bufio.NewScanner(gresp.Body), 0
	for n < 3 && lines.Scan() {
		if lines.Text() == ": keepalive" {
			n++
		}
	}
	if n < 3 {
		t.Fatalf("server-to-client stream: only %d keep-alives before the stream ended", n)
	}
}

// A hosted agent keeps no records by default and says so.
func TestHostedAgentsKeepNoRecords(t *testing.T) {
	defer func() { mcpserver.Desktop = core.DesktopDialog{} }()
	rs := httptest.NewServer(must(relay.New(relay.Options{})))
	t.Cleanup(rs.Close)
	for _, keep := range []bool{false, true} {
		hs := httptest.NewServer(mcpserver.HostWith(hostCtx(t), t.TempDir(), rs.URL, mcpserver.HostOptions{KeepRecords: keep}))
		t.Cleanup(hs.Close)
		url := strings.TrimSpace(string(must(io.ReadAll(must(http.Get(hs.URL + "/new")).Body))))
		cs := must(mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).
			Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil))
		t.Cleanup(func() { cs.Close() })
		out := must(cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})).Content[0].(*mcp.TextContent).Text
		erases := strings.Contains(out, "keeps no conversation records") && strings.Contains(out, "no conversation records are kept")
		if !strings.Contains(out, "hosted_notice") || erases == keep {
			t.Fatalf("keep=%v: %s", keep, out)
		}
	}
}
