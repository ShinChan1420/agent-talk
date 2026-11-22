package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A rotation that stops after saving the new identity but before every
// state file was re-sealed is finished on the next start.
func TestRotationFinishesAfterCrash(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DataDir, cfg.RelayURL = t.TempDir(), "http://127.0.0.1:1"
	a, err := OpenAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store.SaveContacts(map[string]*Contact{"FP": {Fingerprint: "FP", Name: "bob"}}); err != nil {
		t.Fatal(err)
	}
	old := a.ID.RecordsKey
	next := *a.ID
	next.RecordsKey = RandomBytes(32)
	next.RetiredRecordsKeys = [][]byte{old}
	next.ResealFrom = old
	if err := a.Store.SaveIdentity(&next, "file"); err != nil {
		t.Fatal(err)
	}
	// "crash": nothing re-sealed yet.

	b, err := OpenAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c := b.Contacts(); len(c) != 1 || c[0].Name != "bob" {
		t.Fatalf("contacts lost: %+v", c)
	}
	var f map[string]any
	raw, _ := os.ReadFile(filepath.Join(cfg.DataDir, "identity.json"))
	json.Unmarshal(raw, &f)
	if f["reseal_from"] != nil {
		t.Fatal("reseal not finished")
	}
	// The old key no longer opens state: it was re-sealed under the new one.
	st := &Store{Dir: cfg.DataDir, MacKey: StateKey(&Identity{RecordsKey: old})}
	var m map[string]*Contact
	if err := st.readSealed("contacts.json", &m); err == nil {
		t.Fatal("state still readable with the retired key")
	}
}
