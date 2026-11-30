// Exit status reporting for host commands.
package hostvm

import (
	"os/exec"
	"syscall"
)

// exitStatus returns the exit code, negative signal number, or 1 for other errors.
func exitStatus(err error) int {
	if e, ok := err.(*exec.ExitError); ok {
		if s, ok := e.Sys().(syscall.WaitStatus); ok && s.Signaled() {
			return -int(s.Signal())
		}
		return e.ExitCode()
	}
	return 1
}
