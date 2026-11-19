//go:build windows

package core

// On Windows, C:\ProgramData\AgentLink is writable only by Administrators
// when created by an administrator; ACLs are not re-checked here.
func checkPolicyOwnership(path string) error { return nil }
