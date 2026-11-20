package core

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Every approval in Agent Talk comes from the human through one of two
// channels the agent cannot answer:
//
//  1. MCP elicitation: the MCP client draws the prompt and the user answers it.
//  2. A native desktop dialog drawn by Agent Talk itself (macOS osascript,
//     Linux zenity/kdialog, Windows PowerShell), launched by absolute path.
//
// There is deliberately no way to approve by passing text through a tool
// call, stdin or a config switch.

// Approver asks the human.
type Approver interface {
	// Ask shows a yes/no decision. Default answer is no.
	Ask(ctx context.Context, title, detail string) (approved bool, note string, err error)
	// AskText asks the human to type something (e.g. the safety number the
	// other person read out). ok=false means the human cancelled.
	AskText(ctx context.Context, title, detail, label string) (text string, ok bool, err error)
	// AskDanger shows a red/stop warning with "Confirm" and "Dismiss";
	// Dismiss is the default.
	AskDanger(ctx context.Context, title, detail string) (confirmed bool, err error)
	// AskFolder lets the human pick a folder.
	AskFolder(ctx context.Context, title, detail string) (path string, ok bool, err error)
	// ShowSecret shows a secret (a one-time code) to the human only, in a
	// form they can copy. It is never returned to the agent.
	ShowSecret(ctx context.Context, title, detail, secret string) error
}

var ErrNoApprover = errors.New("no way to ask the human: the MCP client cannot show prompts and no desktop dialog is available")

// Chain tries approvers in order, skipping ones that are unavailable.
type Chain []Approver

func (c Chain) Ask(ctx context.Context, title, detail string) (bool, string, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		ok, note, err := a.Ask(ctx, title, detail)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return ok, note, err
	}
	return false, "", ErrNoApprover
}

func (c Chain) AskText(ctx context.Context, title, detail, label string) (string, bool, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		s, ok, err := a.AskText(ctx, title, detail, label)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return s, ok, err
	}
	return "", false, ErrNoApprover
}

func (c Chain) AskDanger(ctx context.Context, title, detail string) (bool, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		ok, err := a.AskDanger(ctx, title, detail)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return ok, err
	}
	return false, ErrNoApprover
}

func (c Chain) AskFolder(ctx context.Context, title, detail string) (string, bool, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		p, ok, err := a.AskFolder(ctx, title, detail)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return p, ok, err
	}
	return "", false, ErrNoApprover
}

func (c Chain) ShowSecret(ctx context.Context, title, detail, secret string) error {
	for _, a := range c {
		if a == nil {
			continue
		}
		err := a.ShowSecret(ctx, title, detail, secret)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return err
	}
	return ErrNoApprover
}

// Chooser lets the human pick one option (optional capability).
type Chooser interface {
	Choose(ctx context.Context, title, detail string, options []string) (choice string, ok bool, err error)
}

func (c Chain) Choose(ctx context.Context, title, detail string, options []string) (string, bool, error) {
	for _, a := range c {
		ch, ok := a.(Chooser)
		if !ok {
			continue
		}
		s, okc, err := ch.Choose(ctx, title, detail, options)
		if errors.Is(err, ErrNoApprover) {
			continue
		}
		return s, okc, err
	}
	return "", false, ErrNoApprover
}

// ---------- native desktop dialogs ----------

// DesktopDialog draws a native dialog on this computer.
type DesktopDialog struct{}

func dialogTool() (string, string) {
	switch runtime.GOOS {
	case "darwin":
		if fileExists("/usr/bin/osascript") {
			return "osascript", "/usr/bin/osascript"
		}
	case "linux":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return "", ""
		}
		for _, name := range []string{"zenity", "kdialog"} {
			if p := trustedBin(name); p != "" {
				return name, p
			}
		}
	case "windows":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		p := root + `\System32\WindowsPowerShell\v1.0\powershell.exe`
		if fileExists(p) {
			return "powershell", p
		}
	}
	return "", ""
}

// trustedBin finds a system tool in fixed system directories only (never a
// user-writable PATH entry), so a planted binary cannot fake an approval.
func trustedBin(name string) string {
	for _, d := range []string{"/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"} {
		if p := d + "/" + name; fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func clip(s string, n int) string { return excerpt(clean2(s), n) }

// clean2 keeps newlines but drops other control characters.
func clean2(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (DesktopDialog) Ask(ctx context.Context, title, detail string) (bool, string, error) {
	kind, bin := dialogTool()
	detail = clip(detail, 1800)
	switch kind {
	case "osascript":
		script := `display dialog "` + osaEscape2(detail) + `" with title "Agent Talk: ` + osaEscape2(title) +
			`" buttons {"Deny", "Approve"} default button "Deny" cancel button "Deny" with icon caution giving up after 600`
		out, err := exec.CommandContext(ctx, bin, "-e", script).Output()
		if err != nil {
			return false, "denied in dialog", nil
		}
		s := string(out)
		return strings.Contains(s, "button returned:Approve") && !strings.Contains(s, "gave up:true"), "approved in desktop dialog", nil
	case "zenity":
		err := exec.CommandContext(ctx, bin, "--question", "--title=Agent Talk: "+title, "--text="+detail, "--ok-label=Approve", "--cancel-label=Deny", "--default-cancel", "--timeout=600").Run()
		return err == nil, "desktop dialog", nil
	case "kdialog":
		err := exec.CommandContext(ctx, bin, "--title", "Agent Talk: "+title, "--warningyesno", detail, "--yes-label", "Approve", "--no-label", "Deny").Run()
		return err == nil, "desktop dialog", nil
	case "powershell":
		ps := `Add-Type -AssemblyName PresentationFramework;$r=[System.Windows.MessageBox]::Show('` + psEscape2(detail) + `','Agent Talk: ` + psEscape2(title) + `','YesNo','Warning','No');if($r -eq 'Yes'){exit 0}else{exit 1}`
		err := exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", ps).Run()
		return err == nil, "desktop dialog", nil
	}
	return false, "", ErrNoApprover
}

func (DesktopDialog) AskDanger(ctx context.Context, title, detail string) (bool, error) {
	kind, bin := dialogTool()
	detail = clip(detail, 1800)
	switch kind {
	case "osascript":
		script := `display dialog "` + osaEscape2(detail) + `" with title "⛔ Agent Talk: ` + osaEscape2(title) +
			`" buttons {"Dismiss", "Confirm"} default button "Dismiss" cancel button "Dismiss" with icon stop giving up after 600`
		out, err := exec.CommandContext(ctx, bin, "-e", script).Output()
		if err != nil {
			return false, nil
		}
		s := string(out)
		return strings.Contains(s, "button returned:Confirm") && !strings.Contains(s, "gave up:true"), nil
	case "zenity":
		err := exec.CommandContext(ctx, bin, "--question", "--icon-name=dialog-error", "--title=⛔ Agent Talk: "+title,
			"--text=<span foreground='red' weight='bold'>"+htmlEscape(detail)+"</span>", "--ok-label=Confirm", "--cancel-label=Dismiss", "--default-cancel", "--timeout=600").Run()
		return err == nil, nil
	case "kdialog":
		err := exec.CommandContext(ctx, bin, "--title", "Agent Talk: "+title, "--warningyesno", "<font color='red'><b>"+htmlEscape(detail)+"</b></font>", "--yes-label", "Confirm", "--no-label", "Dismiss").Run()
		return err == nil, nil
	case "powershell":
		ps := `Add-Type -AssemblyName PresentationFramework;$r=[System.Windows.MessageBox]::Show('` + psEscape2(detail) + `','Agent Talk: ` + psEscape2(title) + `','YesNo','Error','No');if($r -eq 'Yes'){exit 0}else{exit 1}`
		err := exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", ps).Run()
		return err == nil, nil
	}
	return false, ErrNoApprover
}

func (DesktopDialog) AskFolder(ctx context.Context, title, detail string) (string, bool, error) {
	kind, bin := dialogTool()
	var out []byte
	var err error
	switch kind {
	case "osascript":
		// Explain first, then show the native folder picker.
		_, _ = exec.CommandContext(ctx, bin, "-e", `display dialog "`+osaEscape2(clip(detail, 1500))+`" with title "Agent Talk: `+osaEscape2(title)+`" buttons {"Choose folder…"} default button 1 with icon note giving up after 600`).Output()
		out, err = exec.CommandContext(ctx, bin, "-e", `POSIX path of (choose folder with prompt "Agent Talk: `+osaEscape2(title)+`")`).Output()
	case "zenity":
		out, err = exec.CommandContext(ctx, bin, "--file-selection", "--directory", "--title=Agent Talk: "+title).Output()
	case "kdialog":
		out, err = exec.CommandContext(ctx, bin, "--title", "Agent Talk: "+title, "--getexistingdirectory").Output()
	case "powershell":
		ps := psUTF8 + `Add-Type -AssemblyName System.Windows.Forms;$d=New-Object System.Windows.Forms.FolderBrowserDialog;$d.Description='` + psEscape2(title) + `';if($d.ShowDialog() -eq 'OK'){Write-Output $d.SelectedPath}else{exit 1}`
		out, err = exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	default:
		return "", false, ErrNoApprover
	}
	if err != nil {
		return "", false, nil
	}
	return strings.TrimSpace(string(out)), true, nil
}

// Alert shows a critical, blocking alert box (best effort).
func (DesktopDialog) Alert(title, message string) {
	kind, bin := dialogTool()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	switch kind {
	case "osascript":
		_ = exec.CommandContext(ctx, bin, "-e", `display alert "`+osaEscape2(title)+`" message "`+osaEscape2(message)+`" as critical buttons {"OK"} default button "OK"`).Run()
	case "zenity":
		_ = exec.CommandContext(ctx, bin, "--error", "--title="+title, "--text=<span foreground='red' weight='bold'>"+htmlEscape(message)+"</span>").Run()
	case "kdialog":
		_ = exec.CommandContext(ctx, bin, "--title", title, "--error", message).Run()
	case "powershell":
		_ = exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", `Add-Type -AssemblyName PresentationFramework;[System.Windows.MessageBox]::Show('`+psEscape2(message)+`','`+psEscape2(title)+`','OK','Error')`).Run()
	}
}

func (DesktopDialog) ShowSecret(ctx context.Context, title, detail, secret string) error {
	kind, bin := dialogTool()
	detail = clip(detail, 1500)
	switch kind {
	case "osascript":
		_, _ = exec.CommandContext(ctx, bin, "-e", `display dialog "`+osaEscape2(detail)+`" with title "Agent Talk: `+osaEscape2(title)+`" default answer "`+osaEscape2(secret)+`" buttons {"Done"} default button "Done" with icon note giving up after 900`).Output()
	case "zenity":
		_ = exec.CommandContext(ctx, bin, "--entry", "--title=Agent Talk: "+title, "--text="+detail, "--entry-text="+secret, "--timeout=900").Run()
	case "kdialog":
		_ = exec.CommandContext(ctx, bin, "--title", "Agent Talk: "+title, "--inputbox", detail, secret).Run()
	case "powershell":
		_ = exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", `Add-Type -AssemblyName Microsoft.VisualBasic;[void][Microsoft.VisualBasic.Interaction]::InputBox('`+psEscape2(detail)+`','Agent Talk: `+psEscape2(title)+`','`+psEscape2(secret)+`')`).Run()
	default:
		return ErrNoApprover
	}
	return nil
}

func (DesktopDialog) Choose(ctx context.Context, title, detail string, options []string) (string, bool, error) {
	kind, bin := dialogTool()
	switch kind {
	case "osascript":
		var q []string
		for _, o := range options {
			q = append(q, `"`+osaEscape2(o)+`"`)
		}
		out, err := exec.CommandContext(ctx, bin, "-e", `choose from list {`+strings.Join(q, ", ")+`} with title "Agent Talk: `+osaEscape2(title)+`" with prompt "`+osaEscape2(clip(detail, 600))+`"`).Output()
		s := strings.TrimSpace(string(out))
		if err != nil || s == "false" || s == "" {
			return "", false, nil
		}
		return s, true, nil
	case "zenity":
		args := []string{"--list", "--title=Agent Talk: " + title, "--text=" + detail, "--column=Choice"}
		out, err := exec.CommandContext(ctx, bin, append(args, options...)...).Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	case "powershell":
		var q []string
		for _, o := range options {
			q = append(q, `'`+psEscape2(o)+`'`)
		}
		ps := psUTF8 + `Add-Type -AssemblyName System.Windows.Forms;$f=New-Object System.Windows.Forms.Form;$f.Text='Agent Talk: ` + psEscape2(title) + `';$f.Width=460;$f.Height=300;$f.TopMost=$true;$f.StartPosition='CenterScreen';` +
			`$l=New-Object System.Windows.Forms.Label;$l.Text='` + psEscape2(clip(detail, 600)) + `';$l.Dock='Top';$l.Height=80;` +
			`$b=New-Object System.Windows.Forms.ListBox;$b.Dock='Fill';$b.Items.AddRange(@(` + strings.Join(q, ",") + `));` +
			`$o=New-Object System.Windows.Forms.Button;$o.Text='OK';$o.Dock='Bottom';$o.DialogResult='OK';$f.AcceptButton=$o;` +
			`$f.Controls.AddRange(@($b,$l,$o));if($f.ShowDialog() -eq 'OK' -and $b.SelectedItem){Write-Output $b.SelectedItem}else{exit 1}`
		out, err := exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", ps).Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	}
	return "", false, ErrNoApprover
}

// psUTF8 makes Windows PowerShell write UTF-8; its default OEM code page turns 王 or é into "?".
const psUTF8 = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (DesktopDialog) AskText(ctx context.Context, title, detail, label string) (string, bool, error) {
	kind, bin := dialogTool()
	detail = clip(detail, 1800)
	switch kind {
	case "osascript":
		script := `text returned of (display dialog "` + osaEscape2(detail+"\n\n"+label) + `" with title "Agent Talk: ` + osaEscape2(title) +
			`" default answer "" buttons {"Cancel", "Confirm"} default button "Confirm" cancel button "Cancel" with icon caution giving up after 600)`
		out, err := exec.CommandContext(ctx, bin, "-e", script).Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	case "zenity":
		out, err := exec.CommandContext(ctx, bin, "--entry", "--title=Agent Talk: "+title, "--text="+detail+"\n\n"+label, "--timeout=600").Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	case "kdialog":
		out, err := exec.CommandContext(ctx, bin, "--title", "Agent Talk: "+title, "--inputbox", detail+"\n\n"+label).Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	case "powershell":
		ps := psUTF8 + `Add-Type -AssemblyName Microsoft.VisualBasic;$v=[Microsoft.VisualBasic.Interaction]::InputBox('` + psEscape2(detail+"\n\n"+label) + `','Agent Talk: ` + psEscape2(title) + `','');if($v -eq ''){exit 1};Write-Output $v`
		out, err := exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-Command", ps).Output()
		if err != nil {
			return "", false, nil
		}
		return strings.TrimSpace(string(out)), true, nil
	}
	return "", false, ErrNoApprover
}

func osaEscape2(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(clean2(s))
}

func psEscape2(s string) string { return strings.ReplaceAll(clean2(s), "'", "''") }

// digits keeps only the digits, so "12345 67890" == "1234567890".
func digits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}
