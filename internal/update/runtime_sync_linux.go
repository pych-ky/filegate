// Runtime file synchronization and publication on Linux.
package update

import (
	"golang.org/x/sys/unix"
	"os"
)

// runtimeSyncFile flushes the runtime file through the Linux filesystem.
func runtimeSyncFile(file *os.File) error { return file.Sync() }

// runtimeRename publishes a runtime file without replacing its Linux destination.
func runtimeRename(source, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}
