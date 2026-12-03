package core

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// Conversation records live in a folder the HUMAN chooses (never the agent).
// Each record file is encrypted with AES-256-GCM. Optionally the folder is
// given an OS append-only lock using the user's administrator password, so
// nothing running as the user (including AI agents) can delete or rename
// records. When a conversation ends, its record is sealed with a signature
// and Agent Talk refuses further entries; with the lock enabled the file is
// also made system-immutable.

var ErrNoStorage = errors.New("STORAGE NOT SET UP: before any conversation, your user must choose where Agent Talk keeps conversation records. Call setup_storage (your user picks the folder in a prompt), or ask them to run `agent-talk storage setup`")

var ErrFinalized = errors.New("this conversation has ended and its record is sealed; nothing can be added or changed")

type StorageConfig struct {
	RecordsDir string `json:"records_dir"`
	Locked     bool   `json:"locked"`
	LockNote   string `json:"lock_note,omitempty"`
	SetAt      string `json:"set_at"`
}

func (s *Store) LoadStorage() (*StorageConfig, error) {
	var sc StorageConfig
	if err := s.readSealed("storage.json", &sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

func (s *Store) SaveStorage(sc *StorageConfig) error { return s.writeSealed("storage.json", sc) }

// Privileged runs a command as administrator after the OS asks the HUMAN
// for their password (macOS authorization dialog / Linux polkit). Tests
// replace it.
var Privileged = func(ctx context.Context, reason string, argv []string) error {
	// Test harnesses set this so automated runs never pop a real admin
	// prompt or lock files on the developer's machine.
	if os.Getenv("AGENT_TALK_TEST_NO_OS_LOCK") == "1" {
		return errors.New("OS-level locking disabled for tests")
	}
	switch runtime.GOOS {
	case "darwin":
		var q []string
		for _, a := range argv {
			q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
		}
		script := `do shell script "` + osaEscape2(strings.Join(q, " ")) + `" with prompt "Agent Talk: ` + osaEscape2(reason) + `" with administrator privileges`
		if out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).CombinedOutput(); err != nil {
			return fmt.Errorf("not done (%s)", strings.TrimSpace(string(out)))
		}
		return nil
	case "linux":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return ErrNoApprover
		}
		if out, err := exec.CommandContext(ctx, pkexecBin(), argv...).CombinedOutput(); err != nil {
			return fmt.Errorf("not done (%s)", strings.TrimSpace(string(out)))
		}
		return nil
	}
	return errors.New("OS-level locking is not supported on this platform; records are still encrypted and sealed")
}

func pkexecBin() string {
	if p := trustedBin("pkexec"); p != "" {
		return p
	}
	return "/usr/bin/pkexec"
}

func chattrBin() string {
	if p := trustedBin("chattr"); p != "" {
		return p
	}
	return "/usr/bin/chattr"
}

func lockDirArgs(dir string) []string {
	if runtime.GOOS == "darwin" {
		return []string{"/usr/bin/chflags", "sappnd", dir} // system append-only: add files, never remove
	}
	return []string{chattrBin(), "+a", dir}
}

func lockFileArgs(f string) []string {
	if runtime.GOOS == "darwin" {
		return []string{"/usr/bin/chflags", "schg", f} // system immutable
	}
	return []string{chattrBin(), "+i", f}
}

// SetupStorage lets the HUMAN choose (and optionally lock) the records folder.
func (a *Agent) SetupStorage(ctx context.Context, ap Approver) (*StorageConfig, error) {
	if ap == nil {
		return nil, ErrHumanOnly
	}
	detail := "Agent Talk keeps a record of every conversation ONLY on this computer (and the other person keeps theirs on theirs). Records are encrypted with AES-256, never uploaded, and personal or sensitive values are never written.\n\nChoose a folder you control (for example Documents). A subfolder \"Agent Talk Records\" will be created in it."
	if old, err := a.Store.LoadStorage(); err == nil {
		detail += "\n\nCurrently: " + old.RecordsDir + ". A new folder applies to new conversations; existing records stay where they are."
	}
	a.notify(Event{Kind: EvApprovalNeeded, Urgent: true, Title: "Choose where to keep conversation records", Message: "Agent Talk needs you to pick a folder."})
	dir, ok, err := ap.AskFolder(ctx, "Where should conversation records be kept?", detail)
	if errors.Is(err, ErrNoApprover) {
		return nil, ErrHumanOnly
	}
	if err != nil {
		return nil, err
	}
	if !ok || strings.TrimSpace(dir) == "" {
		return nil, errors.New("no folder chosen; storage not set up")
	}
	dir = NormalizeFolderPath(dir)
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%q is not a full folder path (it should start with / or ~/, or a drive like C:\\ on Windows)", dir)
	}
	if st, err := os.Stat(dir); err != nil {
		// A new folder inside an existing one is fine: create it.
		if pst, perr := os.Stat(filepath.Dir(dir)); perr != nil || !pst.IsDir() {
			return nil, fmt.Errorf("%q does not exist, and neither does its parent folder", dir)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, fmt.Errorf("could not create %q: %w", dir, err)
		}
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%q is a file, not a folder", dir)
	}
	recDir := filepath.Join(dir, "Agent Talk Records")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		return nil, err
	}
	if err := appendLine(filepath.Join(recDir, "README.txt"), []byte("Agent Talk conversation records (encrypted with AES-256). Read them with `agent-talk transcript <conversation-id>`.")); err != nil {
		return nil, fmt.Errorf("cannot write to %s: %w", recDir, err)
	}
	sc := &StorageConfig{RecordsDir: recDir, SetAt: time.Now().UTC().Format(time.RFC3339)}

	lockOK, _, err := ap.Ask(ctx, "Protect records from deletion?",
		"Lock \""+recDir+"\" so that nothing on this computer, including AI agents, can delete or rename records without YOUR administrator password.\n\nYour computer will now ask for your password. (Recommended)")
	if err == nil && lockOK {
		if err := Privileged(ctx, "protect your conversation records from deletion", lockDirArgs(recDir)); err != nil {
			sc.LockNote = "lock not applied: " + err.Error()
		} else {
			sc.Locked = true
		}
	} else {
		sc.LockNote = "the user chose not to lock the folder"
	}
	if err := a.Store.SaveStorage(sc); err != nil {
		return nil, err
	}
	a.Store.RecordsDir = recDir
	return sc, nil
}

func (a *Agent) requireStorage() error {
	if a.Store.RecordsDir == "" {
		return ErrNoStorage
	}
	return nil
}

// finalize seals a conversation's record when the conversation ends.
// Caller may hold mu (it does not lock).
func (a *Agent) finalize(c *Conversation, why string) {
	if h, err := a.Store.loadHead(c.RoomID); err == nil && h.Final {
		return
	}
	a.record(c, Record{Event: "finalized", Note: why + " The record is now sealed: nothing can be added or changed."})
	if err := a.Store.FinalizeTranscript(c.RoomID, a.ID.SignSK); err != nil {
		return
	}
	// The bridge forgets: wipe everything it held for this conversation
	// except what is needed to verify the user's sealed record.
	c.Status = "closed"
	// (Messages already received but not yet read by the agent stay queued,
	// encrypted, until the next check_messages hands them over and clears them.)
	c.Requests, c.Skipped, c.Seen = map[string]*RequestState{}, nil, nil
	c.SendCK, c.RecvCK, c.PendingPairKey, c.PendingEphSK, c.PendingHello, c.CodeKey = "", "", "", "", "", ""
	_ = a.Store.SaveConversation(c)
	if sc, err := a.Store.LoadStorage(); err == nil && sc.Locked {
		path := a.Store.TranscriptPath(c.RoomID)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if err := Privileged(ctx, "make the finished conversation record with "+c.PeerName+" permanent", lockFileArgs(path)); err != nil {
				a.notify(Event{Kind: EvSecurity, Title: "Record sealed but not OS-locked", Message: "The conversation record is signed and sealed, but the permanent OS lock was not applied: " + err.Error()})
			}
		}()
	}
}

// ---------- store side ----------

// Record files are named  <when>-<host>-<guest>-<short id>.agent-talk
// e.g. 2026-11-19_2314-Shin-Claude-Alex-Codex-k3J9xQ.agent-talk. The name is
// fixed when the first record is written (never renamed: the folder may be
// append-only) and remembered in the sealed head.
func (s *Store) recordBase(id string) string {
	if h, err := s.loadHead(id); err == nil && h.FileBase != "" {
		return h.FileBase
	}
	s.nmu.Lock()
	defer s.nmu.Unlock()
	if b, ok := s.names[id]; ok {
		return b
	}
	return id
}

func (s *Store) TranscriptPath(id string) string {
	return filepath.Join(s.RecordsDir, s.recordBase(id)+".agent-talk")
}

// EraseConversation deletes everything stored about a conversation: its
// state, record, record index and audit copy (erase_on_close). The state
// goes first, under the append lock, so an integrity check never sees a
// half-erased conversation.
func (s *Store) EraseConversation(id string) error {
	if err := safeID(id); err != nil {
		return err
	}
	s.amu.Lock()
	defer s.amu.Unlock()
	paths := []string{s.path("conversations", id+".json")}
	if s.RecordsDir != "" { // record paths are only meaningful with a records folder
		paths = append(paths, s.TranscriptPath(id), s.AuditPath(id))
	}
	paths = append(paths, s.path("transcripts", id+".head"))
	var errs []error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	s.nmu.Lock()
	delete(s.names, id)
	s.nmu.Unlock()
	return errors.Join(errs...)
}

func (s *Store) AuditPath(id string) string {
	return filepath.Join(s.RecordsDir, s.recordBase(id)+".audit.jsonl")
}

func (s *Store) IncidentPath(id string) string {
	return filepath.Join(s.RecordsDir, s.recordBase(id)+".incident.txt")
}

// NameRecord sets the file name for a conversation's record before it is
// first written. Both sides compute the same name.
func (s *Store) NameRecord(id, host, guest string, started time.Time) {
	short := id
	if len(short) > 6 {
		short = short[:6]
	}
	base := started.Local().Format("2006-01-02_1504") + "-" + fileSafe(host) + "-" + fileSafe(guest) + "-" + fileSafe(short)
	s.nmu.Lock()
	if s.names == nil {
		s.names = map[string]string{}
	}
	s.names[id] = base
	s.nmu.Unlock()
}

// fileSafe keeps letters (any script) and digits; everything else becomes
// a dash. Names that look like personal data are not used at all.
func fileSafe(name string) string {
	if len(DetectSensitive(name)) > 0 {
		return "redacted"
	}
	var b strings.Builder
	dash := false
	n := 0
	for _, r := range name {
		if n >= 32 {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			b.WriteRune(r)
			dash = false
			n++
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
			n++
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unknown"
	}
	return out
}

func (s *Store) loadHead(id string) (*transcriptHead, error) {
	var h transcriptHead
	if err := s.readSealed(filepath.Join("transcripts", id+".head"), &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func finalSigBytes(id string, h *transcriptHead) []byte {
	return []byte(fmt.Sprintf("agent-talk/final-record/v1|%s|%d|%s", id, h.Count, h.Hash))
}

// FinalizeTranscript signs the final state of the record and blocks appends.
func (s *Store) FinalizeTranscript(id string, sk ed25519.PrivateKey) error {
	s.amu.Lock()
	defer s.amu.Unlock()
	h, err := s.loadHead(id)
	if err != nil {
		return err
	}
	h.Final = true
	h.FinalAt = time.Now().UTC().Format(time.RFC3339)
	h.SignerPK = B64(sk.Public().(ed25519.PublicKey))
	h.FinalSig = B64(ed25519.Sign(sk, finalSigBytes(id, h)))
	return s.writeSealed(filepath.Join("transcripts", id+".head"), h)
}

// NormalizeFolderPath accepts the ways a Mac user may paste a folder:
// 'quoted' or "quoted" paths (Copy as Pathname), backslash-escaped spaces
// (dragged into Terminal), file:// URLs, and ~/ for the home folder.
func NormalizeFolderPath(p string) string {
	p = strings.TrimSpace(p)
	for len(p) >= 2 && ((p[0] == '\'' && p[len(p)-1] == '\'') || (p[0] == '"' && p[len(p)-1] == '"')) {
		p = strings.TrimSpace(p[1 : len(p)-1])
	}
	if strings.HasPrefix(p, "file://") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
			if len(p) >= 3 && p[0] == '/' && p[2] == ':' { // file:///C:/Users/...
				p = p[1:]
			}
		}
	}
	// On Windows a backslash is the path separator, not a shell escape.
	if runtime.GOOS != "windows" && (strings.Contains(p, "\\ ") || strings.Contains(p, "\\(") || strings.Contains(p, "\\)") || strings.Contains(p, "\\'")) {
		var b strings.Builder
		for i := 0; i < len(p); i++ {
			if p[i] == '\\' && i+1 < len(p) {
				i++
			}
			b.WriteByte(p[i])
		}
		p = b.String()
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	if p == "" {
		return p
	}
	return filepath.Clean(p)
}
