// File synchronization on Linux.
package broker

import "os"

// syncFile flushes a file through the Linux filesystem.
func syncFile(f *os.File) error { return f.Sync() }
