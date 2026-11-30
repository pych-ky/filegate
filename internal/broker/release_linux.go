// Linux support boundaries and filesystem identity for releases.
package broker

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// releaseStatIdentity returns the Linux file identity used to bind a release destination.
func releaseStatIdentity(st unix.Stat_t) releaseIdentity {
	return releaseIdentity{Device: fmt.Sprint(st.Dev), Inode: st.Ino, Birth: "unsupported"}
}

// releaseFilesystemSupported reports whether release publication is supported on Linux.
func releaseFilesystemSupported(fd int) bool { return false }

// releaseBootID rejects release boot binding on unsupported Linux hosts.
func releaseBootID() (string, error) { return "", failure("DESTINATION_UNSUPPORTED", 409) }

// releaseRename refuses release publication on unsupported Linux hosts.
func releaseRename(staging int, source string, root int, final string) error {
	return failure("DESTINATION_UNSUPPORTED", 409)
}
