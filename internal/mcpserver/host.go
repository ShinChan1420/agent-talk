package mcpserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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

// PendingWait is how long /pending/<token>/wait holds a notifier's request
// when nothing arrives.
var PendingWait = 10 * time.Minute

// safeHost guards the Host header: it ends up in URLs handed to the person.
var safeHost = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

type hosted struct {
	s      *mcp.Server
	a      *core.Agent
	notice atomic.Bool // update notice delivered since this server started
}

// Host serves Agent Talk over MCP Streamable HTTP, so agents connect by URL
// with nothing installed. GET /new hands out a fresh URL /mcp/<id>; each id
// is one agent whose keys and records live in root/<id> on THIS machine.
// GET /pending/<token>?wait=55 lets a notifier run by that agent's human wait
// until anything is waiting (agents never use it: they read only when their
// user asks); the token is a keyed hash of the id, so tool
// output never shows the id that authorises /mcp/.
func Host(ctx context.Context, root, relayURL string) http.Handler {
	return HostWith(ctx, root, relayURL, HostOptions{})
}

// HostOptions adjust Host for running behind a proxy such as Cloudflare Tunnel.
type HostOptions struct {
	// PublicURL is the address agents use, e.g. https://agent-talk.example.com.
	// Connection and inbox-check URLs use it instead of the request's Host.
	PublicURL string
	// TrustCloudflare takes each client's address from CF-Connecting-IP for
	// the per-address limits. Only safe when the port is reachable through
	// Cloudflare alone; anyone else could set the header.
	TrustCloudflare bool
	// KeepRecords keeps hosted agents' conversation records on the server.
	// Off by default: everything about a conversation is erased when it ends.
	KeepRecords bool
	// JoinKey, if set, is required to create a new agent: GET /new?key=<JoinKey>.
	// Agents that already exist keep working with their own URLs.
	JoinKey string
}

var publicURL = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

// ValidPublicURL reports whether s is a usable --public-url (scheme and host only).
func ValidPublicURL(s string) bool { return publicURL.MatchString(s) }

// PendingHeartbeat: while /pending/.../wait holds a request, a space is sent this often, so
// proxies that drop silent responses (Cloudflare after 100 s) keep it open.
var PendingHeartbeat = 25 * time.Second

func HostWith(ctx context.Context, root, relayURL string, opt HostOptions) http.Handler {
	// The address agents reach this host at. Behind a proxy it is fixed;
	// otherwise it is taken from the Host header, which must be plain (it
	// ends up in URLs handed to the person).
	base := func(r *http.Request) (string, bool) {
		if opt.PublicURL != "" {
			return opt.PublicURL, true
		}
		if !safeHost.MatchString(r.Host) {
			return "", false
		}
		return "http://" + r.Host, true
	}
	clientIP := func(r *http.Request) string { return clientAddr(r, opt.TrustCloudflare) }
	heartbeat, pendingWait := PendingHeartbeat, PendingWait // fixed for this host
	// Approvals must reach the connecting person through their own client, never this screen.
	Desktop = nil
	key := hostKey(root)
	token := func(id string) string {
		m := hmac.New(sha256.New, key)
		// v2: URLs that 1.0.0 handed to agents as listeners stop working.
		m.Write([]byte("agent-talk/pending/v2|" + id))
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
		baseURL, okb := base(r)
		if !hostedID.MatchString(id) || !okb {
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
		cfg.EraseOnClose = !opt.KeepRecords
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
		h.s = newServer(a, baseURL+"/pending/"+token(id), &h.notice)
		a.Notify = mcpLog{h.s}
		go watch(ctx, a)
		agents[id] = h
		return h
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp/", sseKeepAlive(heartbeat, mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if h := load(filepath.Base(r.URL.Path), r); h != nil {
			return h.s
		}
		return nil
	}, &mcp.StreamableHTTPOptions{SessionTimeout: SessionIdle})))
	mux.HandleFunc("/pending/", func(w http.ResponseWriter, r *http.Request) {
		// /pending/<token>       counts what is waiting (?wait=N, max 55, long-polls)
		// /pending/<token>/wait  holds until something is waiting, up to 10 min (human notifiers)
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
		// Holding the request until something is queued lets a notifier react
		// at once instead of polling every few seconds.
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		d := time.Duration(max(0, min(wait, 55))) * time.Second
		if mode == "wait" {
			d = pendingWait
		}
		var n int
		if mode == "wait" {
			// Start the response now and keep it alive, or a proxy such as
			// Cloudflare gives up after 100 s. Leading spaces are valid JSON.
			fl, _ := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			if fl != nil {
				fl.Flush()
			}
			done := make(chan int, 1)
			go func() { done <- h.a.WaitPending(r.Context(), d) }()
			t := time.NewTicker(heartbeat)
			defer t.Stop()
		wait:
			for {
				select {
				case n = <-done:
					break wait
				case <-t.C:
					_, _ = w.Write([]byte(" "))
					if fl != nil {
						fl.Flush()
					}
				}
			}
		} else {
			n = h.a.WaitPending(r.Context(), d)
		}
		fmt.Fprintf(w, `{"pending":%d}`, n)
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) {
		baseURL, okb := base(r)
		if !okb {
			http.Error(w, "bad host", http.StatusBadRequest)
			return
		}
		if opt.JoinKey != "" && subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("key")), []byte(opt.JoinKey)) != 1 {
			http.Error(w, "this Agent Talk host is private: ask its owner for the join key and fetch /new?key=<join key>", http.StatusForbidden)
			return
		}
		b := make([]byte, 16)
		rand.Read(b)
		rnd := hex.EncodeToString(b)
		fmt.Fprintf(w, "%s/mcp/%s%s\n", baseURL, rnd, tag(rnd))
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

// clientAddr is the client's address, from Cloudflare's CF-Connecting-IP
// header when the host runs behind Cloudflare (trustCF).
func clientAddr(r *http.Request, trustCF bool) string {
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); trustCF && net.ParseIP(ip) != nil {
		return ip
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// hostKey is the host's secret for /pending tokens, created once in root.
func hostKey(root string) []byte {
	p := filepath.Join(root, "host.key")
	if b, err := os.ReadFile(p); err == nil && len(b) == 32 {
		return b
	}
	b := make([]byte, 32)
	rand.Read(b)
	_ = os.MkdirAll(root, 0o700)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		log.Printf("host key not saved, inbox-check URLs change on restart: %v", err)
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

// sseKeepAlive writes an SSE comment (": keepalive") every PendingHeartbeat
// on MCP event streams. MCP clients keep a stream open for messages from the
// server, which can be silent for a long time; proxies such as Cloudflare
// end a response with no body bytes for 100 s (error 524), and clients then
// drop the server. SSE parsers ignore comment lines. The MCP library writes
// each event in one Write, and the mutex keeps a comment from landing inside
// one.
func sseKeepAlive(every time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kw := &keepAliveWriter{w: w}
		done := make(chan struct{})
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-r.Context().Done():
					return
				case <-t.C:
					kw.ping()
				}
			}
		}()
		defer func() {
			close(done)
			kw.mu.Lock()
			kw.finished = true
			kw.mu.Unlock()
		}()
		h.ServeHTTP(kw, r)
	})
}

type keepAliveWriter struct {
	mu       sync.Mutex
	w        http.ResponseWriter
	sse      bool // the response is an event stream and its headers are out
	finished bool
}

func (k *keepAliveWriter) Header() http.Header { return k.w.Header() }

func (k *keepAliveWriter) WriteHeader(code int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sse = code == http.StatusOK && strings.HasPrefix(k.w.Header().Get("Content-Type"), "text/event-stream")
	k.w.WriteHeader(code)
}

func (k *keepAliveWriter) Write(b []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.sse && strings.HasPrefix(k.w.Header().Get("Content-Type"), "text/event-stream") {
		k.sse = true // headers go out with the first write
	}
	return k.w.Write(b)
}

func (k *keepAliveWriter) Flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if f, ok := k.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (k *keepAliveWriter) Unwrap() http.ResponseWriter { return k.w }

func (k *keepAliveWriter) ping() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.sse || k.finished {
		return
	}
	if _, err := k.w.Write([]byte(": keepalive\n\n")); err == nil {
		if f, ok := k.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}
