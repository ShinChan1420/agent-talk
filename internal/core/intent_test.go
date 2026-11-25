package core_test

import (
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func TestClassifyIntent(t *testing.T) {
	cases := map[string]string{
		"I would like to start a conversation":      core.IntentStart,
		"I would like to join a conversation":       core.IntentJoin,
		"i'd like to start a convo with Bob":        core.IntentStart,
		"Can you set up a chat with my colleague?":  core.IntentStart,
		"create an invite for Alice":                core.IntentStart,
		"give me a code so Sam can connect":         core.IntentStart,
		"new conversation please":                   core.IntentStart,
		"Alice invited me, let's get in":            core.IntentJoin,
		"I have a code from Bob":                    core.IntentJoin,
		"join Bob's chat":                           core.IntentJoin,
		"I got an invitation":                       core.IntentJoin,
		"I don't want to start one, I want to join": core.IntentJoin,
		"not join, start a new session":             core.IntentStart,
		"connect me with Bob":                       core.IntentAmbiguous,
		"I want to talk to the other agent":         core.IntentAmbiguous,
		"start or join, whichever":                  core.IntentAmbiguous,
		"what's the weather today?":                 core.IntentUnclear,
		"我想开始一个对话":                                  core.IntentStart,
		"我想加入对话":                                    core.IntentJoin,
		"帮我和Bob聊天":                                  core.IntentAmbiguous,
	}
	for text, want := range cases {
		if got := core.ClassifyIntent(text); got.Action != want {
			t.Errorf("%q: got %s want %s (%v)", text, got.Action, want, got.Reasons)
		}
	}
	if in := core.ClassifyIntent("join with AL1-P-2JY6F-HOGXC-TH5C2"); !in.CodeInText || in.Action != core.IntentJoin {
		t.Errorf("code in text not detected: %+v", in)
	}
}
