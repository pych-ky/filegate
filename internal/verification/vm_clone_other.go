//go:build !darwin

// Report that VM fixture file cloning requires macOS.
package verification

import "errors"

// vmCloneFile returns the unsupported-platform result for fixture cloning.
func vmCloneFile(source, target string) error {
	return errors.New("VM_FIXTURE_WORKSPACE_REQUIRES_DARWIN")
}
