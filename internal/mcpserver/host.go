package mcpserver

import (
	"context"
	"crypto/rand"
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
// GET /pending/<id> lets that agent's 5-second background listener see
// whether anything is waiting.
func Host(ctx context.Context, root, relayURL string) http.Handler {
	// Approvals must reach the connecting person through their own client, never this screen.
	Desktop = nil
	var mu sync.Mutex
	agents := map[string]*hosted{}
	load := func(r *http.Request) *hosted {
		id := filepath.Base(r.URL.Path)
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
		h.s = newServer(a, "http://"+r.Host+"/pending/"+id, &h.notice)
		a.Notify = mcpLog{h.s}
		go watch(ctx, a)
		agents[id] = h
		return h
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp/", mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if h := load(r); h != nil {
			return h.s
		}
		return nil
	}, nil))
	mux.HandleFunc("/pending/", func(w http.ResponseWriter, r *http.Request) {
		h := load(r)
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
