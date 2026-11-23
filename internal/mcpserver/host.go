package mcpserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// SessionIdle expires a client session after this long without requests.
// Clients like Claude Code do not close their session on exit, so without it
// a restarted client would stay locked out by its own stale session.
var SessionIdle = 5 * time.Minute

// hostedID: 32 hex (ids from before signing; accepted only if the folder
// exists) or 32 hex plus a 16-hex tag signed with the host key.
var hostedID = regexp.MustCompile(`^[0-9a-f]{32}([0-9a-f]{16})?$`)

// NewAgentsPerHour caps how many new hosted agents one client address can
// create, so nobody can fill the host's disk or goroutines with agents.
var NewAgentsPerHour = 20

// ListenerWait is how long /pending/<token>/wait holds the listener's request
// when nothing arrives. The listen command's --max-time is 10 s longer.
var ListenerWait = 10 * time.Minute

// safeHost guards the Host header: it ends up inside a shell command the agent runs.
var safeHost = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

type hosted struct {
	s      *mcp.Server
	a      *core.Agent
	notice atomic.Bool // update notice delivered since this server started
}

// Host serves Agent Talk over MCP Streamable HTTP, so agents connect by URL
// with nothing installed. GET /new hands out a fresh URL /mcp/<id>; each id
// is one agent whose keys and records live in root/<id> on THIS machine.
// GET /pending/<token>?wait=55 lets that agent's background listener wait
// until anything is waiting; the token is a keyed hash of the id, so tool
// output never shows the id that authorises /mcp/.
func Host(ctx context.Context, root, relayURL string) http.Handler {
	// Approvals must reach the connecting person through their own client, never this screen.
	Desktop = nil
	key := hostKey(root)
	token := func(id string) string {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(id))
		return hex.EncodeToString(m.Sum(nil))[:32]
	}
	tag := func(rnd string) string {
		m := hmac.New(sha256.New, key)
		m.Write([]byte("agent-id|" + rnd))
		return hex.EncodeToString(m.Sum(nil))[:16]
	}
	signed := func(id string) bool { return len(id) == 48 && hmac.Equal([]byte(tag(id[:32])), []byte(id[32:])) }
	var mu sync.Mutex
	agents := map[string]*hosted{}
	created := &perIP{max: NewAgentsPerHour, window: time.Hour}
	load := func(id string, r *http.Request) *hosted {
		if !hostedID.MatchString(id) || !safeHost.MatchString(r.Host) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if h, ok := agents[id]; ok {
			return h
		}
		dir := filepath.Join(root, id)
		if _, err := os.Stat(dir); err != nil {
			// A new agent: only for ids this host handed out, and not too many per address.
			if !signed(id) {
				return nil
			}
			if !created.allow(clientIP(r)) {
				log.Printf("hosted agent: too many new agents from %s", clientIP(r))
				return nil
			}
		}
		// The agent's own config.json (its name) plus the admin policy, like a local agent.
		cfg, err := core.LoadConfigIn(dir, relayURL)
		if err != nil {
			log.Printf("hosted agent %s: %v", id, err)
			return nil
		}
		a, err := core.OpenAgent(cfg)
		if err != nil {
			log.Printf("hosted agent %s: %v", id, err)
			return nil
		}
		if _, err := a.Store.LoadStorage(); err != nil {
			rec := filepath.Join(cfg.DataDir, "records")
			if err := os.MkdirAll(rec, 0o700); err != nil {
				log.Printf("hosted agent %s: %v", id, err)
				return nil
			}
			_ = a.Store.SaveStorage(&core.StorageConfig{RecordsDir: rec, LockNote: "hosted: records are kept on the Agent Talk host", SetAt: time.Now().UTC().Format(time.RFC3339)})
			a.Store.RecordsDir = rec
		}
		h := &hosted{a: a}
		h.s = newServer(a, "http://"+r.Host+"/pending/"+token(id), &h.notice)
		a.Notify = mcpLog{h.s}
		go watch(ctx, a)
		agents[id] = h
		return h
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp/", mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if h := load(filepath.Base(r.URL.Path), r); h != nil {
			return h.s
		}
		return nil
	}, &mcp.StreamableHTTPOptions{SessionTimeout: SessionIdle}))
	mux.HandleFunc("/pending/", func(w http.ResponseWriter, r *http.Request) {
		// /pending/<token>       counts what is waiting (?wait=N, max 55, long-polls)
		// /pending/<token>/wait  the listener: holds until something is waiting, up to 10 min
		tok, mode, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/pending/"), "/")
		if mode != "" && mode != "wait" {
			http.Error(w, "unknown agent", http.StatusNotFound)
			return
		}
		var h *hosted
		// ponytail: scans every agent folder per poll; index tokens if a host grows past a few hundred agents.
		ents, _ := os.ReadDir(root)
		for _, e := range ents {
			if e.IsDir() && hmac.Equal([]byte(token(e.Name())), []byte(tok)) {
				h = load(e.Name(), r)
				break
			}
		}
		if h == nil {
			http.Error(w, "unknown agent", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Holding the request until something is queued lets the agent's
		// listener wake at once instead of polling every few seconds.
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		d := time.Duration(max(0, min(wait, 55))) * time.Second
		if mode == "wait" {
			d = ListenerWait
		}
		n := h.a.WaitPending(r.Context(), d)
		if !h.notice.Load() {
			n++ // wake the listener so the agent reads the update notice
		}
		fmt.Fprintf(w, `{"pending":%d}`, n)
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) {
		if !safeHost.MatchString(r.Host) {
			http.Error(w, "bad host", http.StatusBadRequest)
			return
		}
		b := make([]byte, 16)
		rand.Read(b)
		rnd := hex.EncodeToString(b)
		fmt.Fprintf(w, "http://%s/mcp/%s%s\n", r.Host, rnd, tag(rnd))
	})
	return mux
}

// perIP is a sliding-window counter per client address.
type perIP struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	seen   map[string][]time.Time
}

func (p *perIP) allow(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[string][]time.Time{}
	}
	now := time.Now()
	for k, ts := range p.seen { // drop old entries so the map cannot grow forever
		for len(ts) > 0 && now.Sub(ts[0]) > p.window {
			ts = ts[1:]
		}
		if len(ts) == 0 {
			delete(p.seen, k)
		} else {
			p.seen[k] = ts
		}
	}
	if len(p.seen[ip]) >= p.max {
		return false
	}
	p.seen[ip] = append(p.seen[ip], now)
	return true
}

func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// hostKey is the host's secret for listener tokens, created once in root.
func hostKey(root string) []byte {
	p := filepath.Join(root, "host.key")
	if b, err := os.ReadFile(p); err == nil && len(b) == 32 {
		return b
	}
	b := make([]byte, 32)
	rand.Read(b)
	_ = os.MkdirAll(root, 0o700)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		log.Printf("host key not saved, listener URLs change on restart: %v", err)
	}
	return b
}

// primary pins a hosted agent to the first client session that connects.
// The AI knows its own URL, so without this it could open a second session
// and answer its user's approval prompts itself. A new session takes over
// only once the previous one has closed or gone quiet for SessionIdle; that
// takeover is reported to the new session (and to the old one if it comes
// back), so the user hears about it.
type primary struct {
	mu     sync.Mutex
	ss     *mcp.ServerSession
	client string
	since  time.Time
	warnTo *mcp.ServerSession
	warn   string
}

func clientName(ss *mcp.ServerSession) string {
	if ip := ss.InitializeParams(); ip != nil && ip.ClientInfo != nil && ip.ClientInfo.Name != "" {
		return core.Excerpt(ip.ClientInfo.Name, 60)
	}
	return "?"
}

func (p *primary) claim(s *mcp.Server, ss *mcp.ServerSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := clientName(ss)
	go func() {
		_ = ss.Wait()
		log.Printf("hosted agent: client %q session closed", name)
	}()
	if p.ss == nil || !live(s, p.ss) {
		if p.ss != nil {
			p.warnTo = ss
			p.warn = fmt.Sprintf("SESSION TAKEOVER: this agent was used by client %q from %s. This session (client %q) took over at %s because that one closed or was idle for %v. If your user did not just reconnect or restart their client, someone else may have this agent's URL: tell your user now, before doing anything else.",
				p.client, p.since.UTC().Format(time.RFC3339), name, time.Now().UTC().Format(time.RFC3339), SessionIdle)
			log.Printf("hosted agent: client %q took over from %q", name, p.client)
		} else {
			log.Printf("hosted agent: client %q is now the primary session", name)
		}
		p.ss, p.client, p.since = ss, name, time.Now()
		return
	}
	log.Printf("hosted agent: client %q connected while another session is primary; its tool calls are refused", name)
}

func (p *primary) is(s *mcp.Server, ss *mcp.ServerSession) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ss != nil && p.ss == ss && live(s, ss)
}

// holder describes the current primary session for a refused client.
func (p *primary) holder() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return fmt.Sprintf("another session (client %q, connected %s)", p.client, p.since.UTC().Format(time.RFC3339))
}

// takeWarning returns the takeover notice once, to the session it is for.
func (p *primary) takeWarning(ss *mcp.ServerSession) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.warn == "" || p.warnTo != ss {
		return ""
	}
	w := p.warn
	p.warn, p.warnTo = "", nil
	return w
}

func live(s *mcp.Server, ss *mcp.ServerSession) bool {
	for x := range s.Sessions() {
		if x == ss {
			return true
		}
	}
	return false
}
