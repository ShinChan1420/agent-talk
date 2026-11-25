package main

import (
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// /download/ serves exactly the regular files in the folder: no listing,
// no subfolders, no hidden files, no paths outside it.
func TestDownloadHandler(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "agent-talk-linux-amd64"), []byte("binary"), 0o644)
	os.WriteFile(filepath.Join(dir, ".secret"), []byte("no"), 0o600)
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(filepath.Dir(dir), "outside"), []byte("no"), 0o600)
	h := downloadHandler(dir)
	get := func(method, path string) (int, string) {
		r := httptest.NewRequest(method, "http://x"+path, nil)
		r.URL.Path = path // keep any ../ as sent, like a raw request
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b, _ := io.ReadAll(w.Body)
		return w.Code, string(b)
	}
	if code, body := get("GET", "/download/agent-talk-linux-amd64"); code != 200 || body != "binary" {
		t.Fatalf("file: %d %q", code, body)
	}
	for _, p := range []string{"/download/", "/download/sub", "/download/.secret", "/download/../outside", "/download/sub/x", "/download/missing"} {
		if code, _ := get("GET", p); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", p, code)
		}
	}
	if code, _ := get("POST", "/download/agent-talk-linux-amd64"); code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", code)
	}
}

// Conversation ids are base64url and can start with "-"; they must stay
// arguments, never be read as flags.
func TestReorderKeepsDashIDs(t *testing.T) {
	cases := map[string][]string{
		"-2sgQ5GL_obYb_B6QfsPFA --verify": {"-2sgQ5GL_obYb_B6QfsPFA"},
		"--data-dir /tmp/x -abc":          {"-abc"},
		"--verify -abc --relay=http://r":  {"-abc"},
		"-abc --config c.json _def":       {"-abc", "_def"},
		"--relay http://r confirm-id":     {"confirm-id"},
	}
	for in, want := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.String("config", "", "")
		fs.Bool("verify", false, "")
		fs.String("data-dir", "", "")
		fs.String("relay", "", "")
		if err := fs.Parse(reorder(strings.Fields(in))); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := fs.Args(); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%q: args %v, want %v", in, got, want)
		}
	}
}
