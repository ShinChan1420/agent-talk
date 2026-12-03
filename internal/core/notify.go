package core

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Notification events.
const (
	EvApprovalNeeded = "approval_needed" // someone is waiting on the human (either side)
	EvRequest        = "request"         // listing it also enables approval_needed (every request now waits for acceptance)
	EvResult         = "result"          // a result for one of our requests arrived
	EvInputNeeded    = "input_needed"    // peer is blocked waiting for our input
	EvPaired         = "paired"          // a conversation was established
	EvSecurity       = "security"        // rejected/suspicious traffic
	EvNote           = "note"            // information only (off by default)
)

type Event struct {
	Kind           string `json:"kind"`
	Title          string `json:"title"`
	Message        string `json:"message"`
	Urgent         bool   `json:"urgent"`
	ConversationID string `json:"conversation_id,omitempty"`
	MessageID      string `json:"message_id,omitempty"`
}

type Notifier interface{ Notify(Event) }

type NotifyConfig struct {
	Enabled bool `json:"enabled"`
	// Native desktop notification (macOS Notification Center, Linux
	// notify-send, Windows balloon tip).
	Desktop bool `json:"desktop"`
	// Play a sound. Urgent events use UrgentSound.
	Sound       bool   `json:"sound"`
	NormalSound string `json:"normal_sound"` // macOS sound name, e.g. "Glass"
	UrgentSound string `json:"urgent_sound"` // e.g. "Sosumi"
	// Optional shell command run for every event (Slack webhook, ntfy, phone
	// push…). Gets AGENT_TALK_EVENT, AGENT_TALK_TITLE, AGENT_TALK_MESSAGE,
	// AGENT_TALK_URGENT, AGENT_TALK_CONVERSATION, AGENT_TALK_MESSAGE_ID.
	Command string `json:"command"`
	// Which events to announce. Empty = all except "note".
	Events []string `json:"events"`
	// While `agent-talk serve` runs, poll the relay in the background this
	// often, so the human hears about requests even when the agent is idle.
	// 0 disables background polling.
	WatchIntervalSeconds int `json:"watch_interval_seconds"`
}

func DefaultNotifyConfig() NotifyConfig {
	return NotifyConfig{Enabled: true, Desktop: true, Sound: true, NormalSound: "Glass", UrgentSound: "Sosumi",
		Events:               []string{EvApprovalNeeded, EvRequest, EvResult, EvInputNeeded, EvPaired, EvSecurity},
		WatchIntervalSeconds: 15}
}

// SystemNotifier makes the noise on this computer.
type SystemNotifier struct {
	Cfg  NotifyConfig
	mu   sync.Mutex
	last map[string]time.Time
}

func NewSystemNotifier(cfg NotifyConfig) *SystemNotifier {
	return &SystemNotifier{Cfg: cfg, last: map[string]time.Time{}}
}

func (n *SystemNotifier) wants(kind string) bool {
	if !n.Cfg.Enabled {
		return false
	}
	if len(n.Cfg.Events) == 0 {
		return kind != EvNote
	}
	for _, e := range n.Cfg.Events {
		if e == kind || e == EvRequest && kind == EvApprovalNeeded {
			return true
		}
	}
	return false
}

func (n *SystemNotifier) Notify(ev Event) {
	if !n.wants(ev.Kind) {
		return
	}
	// Coalesce bursts: at most one non-urgent alert per kind every 5s.
	n.mu.Lock()
	key := ev.Kind + "|" + ev.ConversationID
	if !ev.Urgent && time.Since(n.last[key]) < 5*time.Second {
		n.mu.Unlock()
		return
	}
	n.last[key] = time.Now()
	n.mu.Unlock()
	go n.deliver(ev)
}

func (n *SystemNotifier) deliver(ev Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	title := "Agent Talk"
	if ev.Urgent {
		title = "Agent Talk: action needed"
	}
	sound := n.Cfg.NormalSound
	if ev.Urgent {
		sound = n.Cfg.UrgentSound
	}
	msg := excerpt(ev.Message, 200)
	if n.Cfg.Command != "" {
		run(ctx, n.Cfg.Command, ev)
	}
	switch runtime.GOOS {
	case "darwin":
		if n.Cfg.Desktop {
			script := `display notification "` + osaEscape(msg) + `" with title "` + osaEscape(title) + `" subtitle "` + osaEscape(ev.Title) + `"`
			if n.Cfg.Sound {
				script += ` sound name "` + osaEscape(sound) + `"`
			}
			_ = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Run()
		} else if n.Cfg.Sound && fileExists("/usr/bin/afplay") {
			_ = exec.CommandContext(ctx, "/usr/bin/afplay", "/System/Library/Sounds/"+safeSound(sound)+".aiff").Run()
		}
	case "linux":
		if bin := trustedBin("notify-send"); n.Cfg.Desktop && bin != "" {
			urg := "normal"
			if ev.Urgent {
				urg = "critical"
			}
			// notify-send bodies are markup on most desktops.
			_ = exec.CommandContext(ctx, bin, "-a", "Agent Talk", "-u", urg, "--", clean(title+": "+ev.Title), htmlEscape(clean(msg))).Run()
		}
		if n.Cfg.Sound {
			name := "message"
			if ev.Urgent {
				name = "dialog-warning"
			}
			if runTrusted(ctx, "canberra-gtk-play", "-i", name) != nil &&
				runTrusted(ctx, "paplay", "/usr/share/sounds/freedesktop/stereo/"+name+".oga") != nil {
				if tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0); err == nil {
					tty.Write([]byte("\a"))
					tty.Close()
				}
			}
		}
	case "windows":
		var ps strings.Builder
		if n.Cfg.Sound {
			if ev.Urgent {
				ps.WriteString("[System.Media.SystemSounds]::Exclamation.Play();")
			} else {
				ps.WriteString("[System.Media.SystemSounds]::Asterisk.Play();")
			}
		}
		if n.Cfg.Desktop {
			ps.WriteString(`Add-Type -AssemblyName System.Windows.Forms;$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Information;$n.Visible=$true;`)
			// Peer text goes in through $env:AT_*, never into the script.
			ps.WriteString(`$n.ShowBalloonTip(10000,$env:AT_TITLE,$env:AT_DETAIL,[System.Windows.Forms.ToolTipIcon]::Info);Start-Sleep -Seconds 6;$n.Dispose()`)
		}
		if bin := powershellBin(); ps.Len() > 0 && bin != "" {
			_ = psCmd(ctx, bin, ps.String(), "TITLE", clean(title+": "+ev.Title), "DETAIL", clean(msg)).Run()
		}
	}
}

func run(ctx context.Context, command string, ev Event) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	urgent := "0"
	if ev.Urgent {
		urgent = "1"
	}
	// Event text goes through environment variables only, never into the
	// command line, so peer-controlled text cannot inject shell commands.
	cmd.Env = append(os.Environ(), "AGENT_TALK_EVENT="+ev.Kind, "AGENT_TALK_TITLE="+ev.Title, "AGENT_TALK_MESSAGE="+ev.Message,
		"AGENT_TALK_URGENT="+urgent, "AGENT_TALK_CONVERSATION="+ev.ConversationID, "AGENT_TALK_MESSAGE_ID="+ev.MessageID)
	_ = cmd.Run()
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func osaEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(clean(s))
}

// runTrusted runs a system tool found only in fixed system directories.
func runTrusted(ctx context.Context, name string, args ...string) error {
	bin := trustedBin(name)
	if bin == "" {
		return exec.ErrNotFound
	}
	return exec.CommandContext(ctx, bin, args...).Run()
}

// safeSound keeps a configured sound name to a plain file name.
func safeSound(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r < 0x20 {
			return -1
		}
		return r
	}, strings.ReplaceAll(s, "..", ""))
}

// MultiNotifier fans out to several notifiers.
type MultiNotifier []Notifier

func (m MultiNotifier) Notify(ev Event) {
	for _, n := range m {
		if n != nil {
			n.Notify(ev)
		}
	}
}
