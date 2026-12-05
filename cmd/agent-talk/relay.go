package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/mcpserver"
	"github.com/ShinChan1420/agent-talk/internal/relay"
)

func cmdRelay(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8787", "listen address")
	state := fs.String("state", "", "persist ciphertext state to this file")
	tlsCert := fs.String("tls-cert", "", "TLS certificate (recommended when exposed)")
	tlsKey := fs.String("tls-key", "", "TLS key")
	var roots, revoked multi
	fs.Var(&roots, "org-root", "only allow agents certified by this org root public key (repeatable)")
	fs.Var(&revoked, "revoked-key", "refuse this agent key or fingerprint (repeatable)")
	hostDir := fs.String("host-mcp", "", "also host the MCP server over HTTP (/new, /mcp/<id>), keeping agents' keys in this folder")
	publicURL := fs.String("public-url", "", "address agents use when behind a proxy, e.g. https://agent-talk.example.com")
	behindCF := fs.Bool("behind-cloudflare", false, "take client addresses from Cloudflare's CF-Connecting-IP (only when the port is reachable through Cloudflare alone)")
	keepRecords := fs.Bool("keep-hosted-records", false, "keep hosted agents' conversation records on this server (default: erase everything about a conversation when it ends)")
	relayHost := fs.String("relay-host", "", "with --relay-local-only: also serve the relay API to this public hostname (e.g. relay.example.com), for agents running on people's own computers")
	downloads := fs.String("downloads", "", "serve the files in this folder at /download/<name> (no listing), e.g. release builds")
	relayLocal := fs.Bool("relay-local-only", false, "serve the relay API only to this machine (hosted agents); the network sees /new, /mcp/, /pending/ and /healthz only")
	_ = fs.Parse(args)
	*publicURL = strings.TrimRight(*publicURL, "/")
	if *behindCF && *hostDir != "" && *publicURL == "" {
		return errors.New("--behind-cloudflare needs --public-url (the https address agents use), or connection URLs would say http:// and the wrong host. With Docker, set AGENT_TALK_PUBLIC_URL in .env")
	}
	if *publicURL != "" && !mcpserver.ValidPublicURL(*publicURL) {
		return fmt.Errorf("--public-url %q must be a scheme and host only, like https://agent-talk.example.com", *publicURL)
	}
	srv, err := relay.New(relay.Options{StateFile: *state, OrgRoots: roots, RevokedKeys: revoked, TrustCloudflareIP: *behindCF})
	if err != nil {
		return err
	}
	hs := &http.Server{Addr: *listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 70 * time.Second}
	if *hostDir != "" {
		if *tlsCert != "" {
			return errors.New("--host-mcp does not support --tls-cert yet")
		}
		_, port, _ := net.SplitHostPort(*listen)
		h := mcpserver.HostWith(context.Background(), *hostDir, "http://127.0.0.1:"+port,
			mcpserver.HostOptions{PublicURL: *publicURL, TrustCloudflare: *behindCF, JoinKey: os.Getenv("AGENT_TALK_JOIN_KEY"), KeepRecords: *keepRecords})
		if os.Getenv("AGENT_TALK_JOIN_KEY") == "" && *publicURL != "" {
			log.Printf("WARNING: no join key (AGENT_TALK_JOIN_KEY): anyone who finds %s can create agents", *publicURL)
		}
		mux := http.NewServeMux()
		mux.Handle("/mcp/", h)
		mux.Handle("/new", h)
		mux.Handle("/pending/", h)
		var rh http.Handler = srv
		if *relayLocal {
			rh = relay.LocalOnly(srv, *relayHost)
		}
		if *downloads != "" {
			mux.Handle("/download/", downloadHandler(*downloads))
		}
		mux.Handle("/", rh)
		// Tool calls stay open while a person decides on an approval, so no write deadline.
		hs.Handler, hs.WriteTimeout = mux, 0
		log.Printf("hosting MCP over HTTP: GET /new for a connection URL; agent keys in %s; public URL %q; behind Cloudflare: %v", *hostDir, *publicURL, *behindCF)
	}
	log.Printf("agent-talk relay listening on %s (org-locked: %v, tls: %v)", *listen, len(roots) > 0, *tlsCert != "")
	if *tlsCert != "" {
		return hs.ListenAndServeTLS(*tlsCert, *tlsKey)
	}
	return hs.ListenAndServe()
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// downloadHandler serves the regular files directly inside dir at
// /download/<name>: no folder listing, no subfolders, no hidden files.
func downloadHandler(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/download/")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
			http.NotFound(w, r)
			return
		}
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Disposition", "attachment; filename="+name)
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, p)
	})
}
