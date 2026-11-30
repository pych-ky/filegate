// Linux file synchronization and exclusive rename for installation.
package localinstall

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFile flushes the file to storage.
func syncFile(file *os.File) error { return file.Sync() }

// renameExclusive publishes the staged directory without replacing an existing name.
func renameExclusive(directory int, source, target string) error {
	return unix.Renameat2(directory, source, directory, target, unix.RENAME_NOREPLACE)
}
