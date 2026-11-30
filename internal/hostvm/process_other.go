//go:build !darwin

// Unsupported host process operations outside Darwin.
package hostvm

import "syscall"

// BootUUID reports that boot identity is unavailable on this platform.
func BootUUID() (string, error) { return "", Error("UNSUPPORTED_HOST") }

// NativeIdentity reports that native process identity is unavailable.
func NativeIdentity(pid int) (Object, error) { return nil, Error("UNSUPPORTED_HOST") }

// GroupEmpty returns the unsupported-platform result for process-group checks.
func GroupEmpty(group int) (bool, error) { return false, Error("UNSUPPORTED_HOST") }

// signalOwned reports that native process signaling is unavailable.
func signalOwned(identity Object, signal syscall.Signal) error { return Error("UNSUPPORTED_HOST") }
