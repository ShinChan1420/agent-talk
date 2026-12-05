package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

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
