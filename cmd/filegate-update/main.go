// Host command for running the update VM.
package main

import (
	"fmt"
	"os"

	"filegate.local/filegate/internal/hostvm"
	"filegate.local/filegate/internal/updaterunner"
	"golang.org/x/sys/unix"
)

// main dispatches the gate protocol or runs the update host.
func main() {
	unix.Umask(0077)
	if handled, code := hostvm.GateMain(os.Args[1:]); handled {
		os.Exit(code)
	}
	if err := updaterunner.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "UPDATE_RUN_FAILED")
		os.Exit(2)
	}
}
