// Command agent-talk: end-to-end encrypted agent-to-agent messaging over MCP.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/ShinChan1420/agent-talk/internal/mcpserver"
	"github.com/ShinChan1420/agent-talk/internal/relay"
)

const usage = `agent-talk: end-to-end encrypted conversations between AI agents (MCP)

Setup
  agent-talk init    [--name NAME] [--relay URL] [--mode personal|enterprise|public] [--dir DIR]
  agent-talk id      show this agent's fingerprint

Run
  agent-talk relay   [--listen 127.0.0.1:8787] [--state FILE] [--org-root PK]... [--revoked-key FP]... [--tls-cert F --tls-key F]
  agent-talk serve [--data-dir DIR] [--relay URL]
                    run the MCP server on stdio (add this to your MCP client).
                    No setup needed: the identity is created on first use and
                    named when a conversation is established.
  agent-talk notify-test   play the normal and urgent notifications

Human-only supervision (run it yourself in a terminal)
  agent-talk confirm CONV_ID               confirm the other agent's identity (compare safety numbers)
  agent-talk contacts                      list known peer identities
  agent-talk contacts revoke FINGERPRINT   refuse a key from now on (impostor, leaked key)
  agent-talk pending                       list requests waiting for approval
  agent-talk accept CONV_ID MESSAGE_ID     accept a request after reading it (approve also works)
  agent-talk decline CONV_ID MESSAGE_ID [REASON]

Records
  agent-talk storage setup                 choose (and lock) the folder for conversation records
  agent-talk storage show                  where records are kept
  agent-talk transcript CONV_ID [--verify]

Identity
  agent-talk identity rotate               new keys (after a suspected leak); peers must re-pair and re-verify
  agent-talk identity move-to-keychain     macOS: move private keys from identity.json into the Keychain

Enterprise
  agent-talk org init   --org-id ID --out org-root.json
  agent-talk org issue  --org-key org-root.json --name NAME --sign-pk PK [--days 365] --out cert.json
  agent-talk audit keygen  --out audit-key.json
  agent-talk audit decrypt --key audit-key.json --log FILE.jsonl

Global flag: --config FILE (or $AGENT_TALK_CONFIG). Data dir: $AGENT_TALK_DATA_DIR (default ~/.agent-talk)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "id":
		err = withAgent(args, func(a *core.Agent, _ []string) error {
			fmt.Printf("name:        %s\nfingerprint: %s\nsign_pk:     %s\ndata_dir:    %s\n", a.ID.Name, core.FormatFingerprint(a.Fingerprint()), core.B64(a.ID.SignPK), a.Cfg.DataDir)
			return nil
		})
	case "relay":
		err = cmdRelay(args)
	case "serve":
		err = withAgent(args, func(a *core.Agent, _ []string) error {
			log.SetOutput(os.Stderr) // stdout belongs to MCP
			unlock, err := core.LockDataDir(a.Cfg.DataDir)
			if err != nil {
				return err
			}
			defer unlock()
			a.Notify = core.NewSystemNotifier(a.Cfg.Notify)
			return mcpserver.Serve(ctx, a)
		})
	case "notify-test":
		err = withAgent(args, func(a *core.Agent, _ []string) error {
			n := core.NewSystemNotifier(a.Cfg.Notify)
			n.Notify(core.Event{Kind: core.EvRequest, Title: "Test: request from peer-agent", Message: "This is what a normal request sounds like."})
			time.Sleep(3 * time.Second)
			n.Notify(core.Event{Kind: core.EvApprovalNeeded, Urgent: true, Title: "Test: peer-agent needs your approval", Message: "This is what an urgent approval sounds like."})
			time.Sleep(4 * time.Second)
			fmt.Println("Sent a normal and an urgent test notification. Change sounds or events under \"notify\" in config.json.")
			return nil
		})
	case "pending":
		err = withAgent(args, cmdPending)
	case "accept", "approve", "decline":
		err = withAgent(args, func(a *core.Agent, rest []string) error { return cmdDecide(ctx, a, cmd, rest) })
	case "transcript":
		err = withAgent(args, cmdTranscript)
	case "confirm", "verify":
		err = withAgent(args, func(a *core.Agent, rest []string) error {
			if len(rest) < 1 {
				return errors.New("usage: agent-talk confirm CONV_ID")
			}
			res, err := a.ConfirmPeer(ctx, core.DesktopDialog{}, rest[0])
			if err != nil {
				return err
			}
			fmt.Println(res.Message)
			return nil
		})
	case "storage":
		err = withAgent(args, func(a *core.Agent, rest []string) error {
			if len(rest) > 0 && rest[0] == "setup" {
				sc, err := a.SetupStorage(ctx, core.DesktopDialog{})
				if err != nil {
					return err
				}
				fmt.Printf("Records folder: %s\nLocked against deletion: %v %s\n", sc.RecordsDir, sc.Locked, sc.LockNote)
				return nil
			}
			sc, err := a.Store.LoadStorage()
			if err != nil {
				fmt.Println("Not set up yet. Run: agent-talk storage setup")
				return nil
			}
			fmt.Printf("Records folder: %s\nLocked against deletion: %v %s\nSet at: %s\n", sc.RecordsDir, sc.Locked, sc.LockNote, sc.SetAt)
			return nil
		})
	case "policy":
		err = withAgent(args, func(a *core.Agent, _ []string) error {
			if a.Cfg.Policy == nil {
				fmt.Printf("No admin policy installed (%s).\n", core.PolicyPath)
				return nil
			}
			b, _ := json.MarshalIndent(a.Cfg.Policy, "", "  ")
			fmt.Printf("Admin policy in force (%s):\n%s\n", core.PolicyPath, b)
			return nil
		})
	case "contacts":
		err = withAgent(args, func(a *core.Agent, rest []string) error {
			if len(rest) >= 2 && rest[0] == "revoke" {
				return a.RevokeContact(ctx, core.DesktopDialog{}, strings.Join(rest[1:], ""))
			}
			for _, c := range a.Contacts() {
				st := "unverified"
				if c.Verified {
					st = "VERIFIED " + c.VerifiedAt[:10]
				}
				if c.Revoked {
					st = "REVOKED"
				}
				fmt.Printf("%-24s %s  %s\n", c.Name, core.FormatFingerprint(c.Fingerprint), st)
				if c.NameConflict != "" {
					fmt.Printf("    ! %s\n", c.NameConflict)
				}
			}
			return nil
		})
	case "identity":
		if len(args) > 0 && args[0] == "move-to-keychain" {
			core.AllowFileIdentityForMigration = true
		}
		err = withAgent(args, func(a *core.Agent, rest []string) error {
			if len(rest) < 1 {
				return errors.New("usage: agent-talk identity rotate|move-to-keychain")
			}
			switch rest[0] {
			case "rotate":
				ok, _, err := core.DesktopDialog{}.Ask(ctx, "Rotate your Agent Talk identity?", "This creates new keys, closes every conversation and revokes every invite. Peers must pair again and re-confirm.")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("cancelled")
				}
				o, n, err := a.RotateIdentity(ctx)
				if err != nil {
					return err
				}
				fmt.Printf("Old fingerprint: %s\nNew fingerprint: %s\nNew sign key for enterprise certs: %s\n", o, n, core.B64(a.ID.SignPK))
				return nil
			case "move-to-keychain":
				if err := a.MoveIdentityToKeychain(); err != nil {
					return err
				}
				fmt.Println("Private keys are now in your login keychain (item \"Agent Talk identity\"). identity.json only holds public data.\nWhen macOS asks, click \"Allow\", NOT \"Always Allow\", so nothing can read the key silently.\nAlso set \"identity\": {\"storage\": \"keychain\"} in config.json.")
				return nil
			}
			return errors.New("usage: agent-talk identity rotate|move-to-keychain")
		})
	case "org":
		err = cmdOrg(args)
	case "audit":
		err = cmdAudit(args)
	case "healthcheck":
		url := "http://127.0.0.1:8787/healthz"
		if len(args) > 0 {
			url = strings.TrimRight(args[0], "/") + "/healthz"
		}
		c := &http.Client{Timeout: 3 * time.Second}
		resp, herr := c.Get(url)
		if herr != nil || resp.StatusCode != 200 {
			err = fmt.Errorf("relay not healthy at %s", url)
		} else {
			fmt.Println("ok")
		}
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func withAgent(args []string, f func(*core.Agent, []string) error) error {
	fs := flag.NewFlagSet("agent-talk", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	verify := fs.Bool("verify", false, "")
	dataDir := fs.String("data-dir", "", "this agent's private folder (one per agent)")
	relayURL := fs.String("relay", "", "relay URL, e.g. http://127.0.0.1:8787")
	_ = fs.Parse(reorder(args))
	if *dataDir != "" {
		if strings.HasPrefix(*dataDir, "~/") {
			home, _ := os.UserHomeDir()
			*dataDir = filepath.Join(home, (*dataDir)[2:])
		}
		os.Setenv("AGENT_TALK_DATA_DIR", *dataDir)
	}
	if *relayURL != "" {
		os.Setenv("AGENT_TALK_RELAY", *relayURL)
	}
	cfg, err := core.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	a, err := core.OpenAgent(cfg)
	if err != nil {
		return err
	}
	rest := fs.Args()
	if *verify {
		rest = append(rest, "--verify")
	}
	return f(a, rest)
}

// agentFlags are withAgent's flags; boolean ones take no value.
var agentFlags = map[string]bool{"config": false, "data-dir": false, "relay": false, "verify": true}

// reorder lets flags appear after positional args. Only the known flags are
// moved: anything else, such as a conversation id that happens to start
// with "-" (base64url ids can), stays a positional argument, and "--" keeps
// the flag parser from reading it as a flag.
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		name, _, hasValue := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		boolFlag, known := agentFlags[name]
		if !strings.HasPrefix(args[i], "-") || !known {
			pos = append(pos, args[i])
			continue
		}
		flags = append(flags, args[i])
		if !hasValue && !boolFlag && i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	return append(append(flags, "--"), pos...)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	name := fs.String("name", "", "agent name shown to peers")
	relayURL := fs.String("relay", "", "relay URL")
	mode := fs.String("mode", "", "default conversation mode")
	dir := fs.String("dir", "", "data directory")
	_ = fs.Parse(args)
	cfg := core.DefaultConfig()
	if v := os.Getenv("AGENT_TALK_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if *dir != "" {
		cfg.DataDir = *dir
	}
	path := filepath.Join(cfg.DataDir, "config.json")
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists; edit it instead", path)
	}
	if *name == "" {
		h, _ := os.Hostname()
		*name = "agent@" + h
	}
	cfg.AgentName = *name
	if *relayURL != "" {
		cfg.RelayURL = *relayURL
	}
	if *mode != "" {
		cfg.DefaultMode = *mode
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.Save(path); err != nil {
		return err
	}
	a, err := core.OpenAgent(cfg)
	if err != nil {
		return err
	}
	fmt.Printf("Created %s\nAgent:       %s\nFingerprint: %s\nSign key:    %s\n", path, a.ID.Name, core.FormatFingerprint(a.Fingerprint()), core.B64(a.ID.SignPK))
	return nil
}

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

func cmdPending(a *core.Agent, _ []string) error {
	convs, _ := a.List()
	n := 0
	for _, c := range convs {
		for _, r := range c.OpenRequests {
			if r.Direction == "in" && (r.Status == core.StatusNeedsApproval || r.Status == core.StatusOpen) {
				n++
				fmt.Printf("%s  %s  from %s  [%s, risk %s]  %s\n", c.ConversationID, r.MessageID, c.PeerName, r.Status, r.Risk, r.Subject)
			}
		}
	}
	if n == 0 {
		fmt.Println("No requests waiting.")
	}
	return nil
}

func cmdDecide(ctx context.Context, a *core.Agent, cmd string, rest []string) error {
	if len(rest) < 2 {
		return errors.New("usage: agent-talk " + cmd + " CONV_ID MESSAGE_ID [REASON]")
	}
	in := core.ReviewInput{ConversationID: rest[0], MessageID: rest[1], Decision: cmd}
	if len(rest) > 2 {
		in.Reason = strings.Join(rest[2:], " ")
		in.NotifyPeer = true
	}
	// The decision is taken in a native desktop dialog, never from stdin,
	// so an agent with shell access cannot answer it.
	st, err := a.Review(ctx, core.DesktopDialog{}, in)
	if err != nil {
		return err
	}
	fmt.Println("Request is now:", st)
	return nil
}

func cmdTranscript(a *core.Agent, rest []string) error {
	if len(rest) < 1 {
		return errors.New("usage: agent-talk transcript CONV_ID [--verify]")
	}
	recs, err := a.Store.ReadTranscript(rest[0])
	if err != nil {
		return err
	}
	if len(rest) > 1 && rest[1] == "--verify" {
		n, err := a.Store.VerifyTranscriptFile(rest[0])
		if err != nil {
			return fmt.Errorf("TRANSCRIPT TAMPERED: %w", err)
		}
		fmt.Printf("Transcript intact: %d records.\n", n)
		return nil
	}
	for _, r := range recs {
		switch r.Event {
		case "sent", "received":
			arrow := "→"
			if r.Direction == "in" {
				arrow = "←"
			}
			kind := r.Kind
			if r.TreatAs != "" && r.TreatAs != r.Kind {
				kind += " (treated as " + r.TreatAs + ")"
			}
			risk := ""
			if r.Risk != nil && r.Risk.Level != core.RiskLow {
				risk = " risk=" + r.Risk.Level
			}
			fmt.Printf("[%s] %s %s %s id=%s%s %s\n  %s\n", r.Time[:19], arrow, r.From, kind, r.MessageID, risk, r.Status, strings.ReplaceAll(r.Body, "\n", "\n  "))
		default:
			d := ""
			if r.Decision != nil {
				d = fmt.Sprintf(" %s by %s %s", r.Decision.Decision, r.Decision.By, r.Decision.Reason)
			}
			fmt.Printf("[%s] * %s %s%s %s\n", r.Time[:19], r.Event, r.MessageID, d, r.Note)
		}
	}
	return nil
}

func writeSecretJSON(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

func cmdOrg(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: agent-talk org init|issue ...")
	}
	fs := flag.NewFlagSet("org", flag.ExitOnError)
	orgID := fs.String("org-id", "", "organisation id")
	out := fs.String("out", "", "output file")
	key := fs.String("org-key", "", "org root key file")
	name := fs.String("name", "", "agent name")
	signPK := fs.String("sign-pk", "", "agent sign_pk (from `agent-talk id`)")
	days := fs.Int("days", 365, "validity")
	_ = fs.Parse(args[1:])
	switch args[0] {
	case "init":
		if *orgID == "" || *out == "" {
			return errors.New("--org-id and --out are required")
		}
		r, err := core.NewOrgRoot(*orgID)
		if err != nil {
			return err
		}
		if err := writeSecretJSON(*out, r); err != nil {
			return err
		}
		fmt.Printf("Org root written to %s (KEEP IT SECRET).\nPublic key (put in trusted_org_roots / relay --org-root):\n%s\n", *out, r.PK)
	case "issue":
		var r core.OrgRoot
		b, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		pk, err := core.UnB64(*signPK)
		if err != nil || len(pk) != 32 || *name == "" || *out == "" {
			return errors.New("--sign-pk (32-byte base64), --name and --out are required")
		}
		c, err := r.Issue(*name, pk, time.Duration(*days)*24*time.Hour)
		if err != nil {
			return err
		}
		if err := writeSecretJSON(*out, c); err != nil {
			return err
		}
		fmt.Printf("Certificate for %s (%s) written to %s, valid until %s\n", *name, core.FormatFingerprint(core.Fingerprint(pk)), *out, c.ExpiresAt)
	default:
		return errors.New("usage: agent-talk org init|issue ...")
	}
	return nil
}

func cmdAudit(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: agent-talk audit keygen|decrypt ...")
	}
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	out := fs.String("out", "", "output key file")
	keyFile := fs.String("key", "", "audit key file")
	logFile := fs.String("log", "", "audit log (.jsonl)")
	_ = fs.Parse(args[1:])
	switch args[0] {
	case "keygen":
		if *out == "" {
			return errors.New("--out is required")
		}
		sk, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := writeSecretJSON(*out, map[string]string{"sk": core.B64(sk.Bytes()), "pk": core.B64(sk.PublicKey().Bytes())}); err != nil {
			return err
		}
		fmt.Printf("Audit key written to %s (KEEP IT SECRET).\nPublic key (enterprise.audit_public_key):\n%s\n", *out, core.B64(sk.PublicKey().Bytes()))
	case "decrypt":
		var k map[string]string
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(b, &k)
		skb, _ := core.UnB64(k["sk"])
		sk, err := ecdh.X25519().NewPrivateKey(skb)
		if err != nil {
			return err
		}
		lb, err := os.ReadFile(*logFile)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(lb)), "\n") {
			var e struct {
				Sealed string `json:"sealed"`
			}
			if json.Unmarshal([]byte(line), &e) != nil {
				continue
			}
			p, err := core.OpenSealed(sk, e.Sealed)
			if err != nil {
				fmt.Fprintln(os.Stderr, "cannot decrypt a record:", err)
				continue
			}
			fmt.Println(string(p))
		}
	default:
		return errors.New("usage: agent-talk audit keygen|decrypt ...")
	}
	return nil
}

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
