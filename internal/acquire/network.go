// Production DNS and dialer setup for URL downloads.
package acquire

import (
	"net"
	"net/http"
	"time"
)

// transport uses the system resolver and a bounded network dialer.
func transport() *http.Transport {
	return newTransport(net.DefaultResolver.LookupNetIP, (&net.Dialer{Timeout: 30 * time.Second}).DialContext, nil)
}
