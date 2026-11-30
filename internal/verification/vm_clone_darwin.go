//go:build darwin

// Clone isolated fixture files on macOS.
package verification

import "golang.org/x/sys/unix"

// vmCloneFile copies a fixture file using the macOS filesystem clone operation.
func vmCloneFile(source, target string) error { return unix.Clonefile(source, target, 0) }
