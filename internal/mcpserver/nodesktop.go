//go:build agenttalk_nodesktop

package mcpserver

// Test builds only (go build -tags agenttalk_nodesktop): no native dialogs,
// so automated runs never pop windows on the developer's screen. This is a
// compile-time switch on purpose: a runtime flag or environment variable
// would let an AI turn the desktop off and answer client prompts itself.
func init() { Desktop = nil }
