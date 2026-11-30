// macOS file synchronization and exclusive rename for installation.
package localinstall

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFile flushes the file and requests a full device flush.
func syncFile(file *os.File) error {
	if err := file.Sync(); err != nil {
		return err
	}
	_, err := unix.FcntlInt(file.Fd(), unix.F_FULLFSYNC, 0)
	return err
}

// renameExclusive publishes the staged directory without replacing an existing name.
func renameExclusive(directory int, source, target string) error {
	return unix.RenameatxNp(directory, source, directory, target, unix.RENAME_EXCL)
}
