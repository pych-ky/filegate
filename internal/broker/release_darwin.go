// macOS filesystem operations for durable release publication.
package broker

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// releaseStatIdentity returns the macOS file identity used to bind a release destination.
func releaseStatIdentity(st unix.Stat_t) releaseIdentity {
	return releaseIdentity{Device: fmt.Sprint(st.Dev), Inode: st.Ino, Birth: fmt.Sprintf("%d:%d", st.Btim.Sec, st.Btim.Nsec)}
}

// releaseFilesystemSupported checks that the destination is on the supported macOS filesystem.
func releaseFilesystemSupported(fd int) bool {
	var st unix.Statfs_t
	return unix.Fstatfs(fd, &st) == nil && st.Flags&unix.MNT_LOCAL != 0 && unix.ByteSliceToString(st.Fstypename[:]) == "apfs"
}

// releaseBootID reads the machine's current OS boot identifier.
func releaseBootID() (string, error) {
	boot, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil || strings.TrimSpace(boot) == "" {
		return "", failure("RECOVERY_REQUIRED", 409)
	}
	return boot, nil
}

// releaseRename publishes the staged file without replacing an existing macOS destination.
func releaseRename(staging int, source string, root int, final string) error {
	return unix.RenameatxNp(staging, source, root, final, unix.RENAME_EXCL)
}
