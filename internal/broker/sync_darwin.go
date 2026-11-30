// Durable file synchronization on macOS.
package broker

import (
	"golang.org/x/sys/unix"
	"os"
)

// syncFile flushes a file using the platform's full synchronization operation.
func syncFile(f *os.File) error {
	if err := f.Sync(); err != nil {
		return err
	}
	_, err := unix.FcntlInt(f.Fd(), unix.F_FULLFSYNC, 0)
	return err
}
