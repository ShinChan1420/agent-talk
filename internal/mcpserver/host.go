package mcpserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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

var hostedID = regexp.MustCompile(`^[0-9a-f]{32}$`)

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
// GET /pending/<token> lets that agent's 5-second background listener see
// whether anything is waiting; the token is a keyed hash of the id, so tool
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
	var mu sync.Mutex
	agents := map[string]*hosted{}
	load := func(id string, r *http.Request) *hosted {
		if !hostedID.MatchString(id) || !safeHost.MatchString(r.Host) {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if h, ok := agents[id]; ok {
			return h
		}
		cfg := core.DefaultConfig()
		cfg.DataDir, cfg.RelayURL = filepath.Join(root, id), relayURL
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
		tok := filepath.Base(r.URL.Path)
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
		n := h.a.Pending(r.Context())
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
		fmt.Fprintf(w, "http://%s/mcp/%s\n", r.Host, hex.EncodeToString(b))
	})
	return mux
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
// only once the previous one has closed.
type primary struct {
	mu sync.Mutex
	ss *mcp.ServerSession
}

func (p *primary) claim(s *mcp.Server, ss *mcp.ServerSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := "?"
	if ip := ss.InitializeParams(); ip != nil && ip.ClientInfo != nil {
		name = ip.ClientInfo.Name
	}
	go func() {
		_ = ss.Wait()
		log.Printf("hosted agent: client %q session closed", name)
	}()
	if p.ss == nil || !live(s, p.ss) {
		p.ss = ss
		log.Printf("hosted agent: client %q is now the primary session", name)
		return
	}
	log.Printf("hosted agent: client %q connected while another session is primary; its tool calls are refused", name)
}

func (p *primary) is(s *mcp.Server, ss *mcp.ServerSession) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ss != nil && p.ss == ss && live(s, ss)
}

func live(s *mcp.Server, ss *mcp.ServerSession) bool {
	for x := range s.Sessions() {
		if x == ss {
			return true
		}
	}
	return false
}
