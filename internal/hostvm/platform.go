// Host operating system and architecture reporting.
package hostvm

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// HostVersion obtains the operating system version.
func (r *Runtime) HostVersion() (Object, error) {
	ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	b, e := exec.CommandContext(ctx, "/usr/bin/sw_vers").Output()
	if e != nil {
		return nil, e
	}
	return Object{"os": string(b), "machine": runtime.GOARCH, "uid": os.Getuid()}, nil
}
