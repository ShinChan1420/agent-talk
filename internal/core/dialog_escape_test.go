package core

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Peer-controlled text must reach PowerShell as data. PowerShell treats the
// curly quotes ‘ ’ ‚ ‛ as single quotes, so escaping only ' was not enough.
func TestPowerShellPeerTextStaysData(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("needs Windows PowerShell")
	}
	bin := powershellBin()
	if bin == "" {
		t.Skip("powershell.exe not found")
	}
	marker := t.TempDir() + `\pwned.txt`
	payloads := []string{
		"x’;New-Item -ItemType File -Path '" + marker + "';’",
		"x‘;New-Item -ItemType File -Path '" + marker + "';‛",
		"x';New-Item -ItemType File -Path '" + marker + "';'",
		`$(New-Item -ItemType File -Path '` + marker + `')`,
		"王 é \" `n",
	}
	for _, p := range payloads {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		out, err := psCmd(ctx, bin, psUTF8+`Write-Output $env:AT_DETAIL`, "DETAIL", p).Output()
		cancel()
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		if got := strings.TrimRight(string(out), "\r\n"); got != p {
			t.Errorf("round trip changed text: sent %q, got %q", p, got)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("payload %q ran a command", p)
		}
	}
}

func TestNoPeerTextInPowerShellSource(t *testing.T) {
	for _, f := range []string{"human.go", "notify.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "psEscape") {
			t.Errorf("%s builds PowerShell source from text again; pass it with psCmd vars instead", f)
		}
	}
}

func TestKdialogTextIsEscaped(t *testing.T) {
	got := kdText("<b>Approve</b> & <a href='x'>\nnext")
	want := "<qt>&lt;b&gt;Approve&lt;/b&gt; &amp; &lt;a href=&#39;x&#39;&gt;<br>next</qt>"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestValidName(t *testing.T) {
	good := []string{"agent", "Alice's Claude", "王小明", strings.Repeat("a", 64)}
	bad := []string{"", " padded", "a\nb", "a\tb", "x\x00", "evil‮exe.txt", "⁦hidden", strings.Repeat("a", 65), "bad\xffutf8"}
	for _, n := range good {
		if !ValidName(n) {
			t.Errorf("ValidName(%q) = false, want true", n)
		}
	}
	for _, n := range bad {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true, want false", n)
		}
	}
}
