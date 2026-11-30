//go:build !darwin

// Report unsupported release recovery operations outside macOS.
package verification

import "errors"

// releaseUnknownStat reports that release identity inspection requires macOS.
func releaseUnknownStat(path string) (Object, error) {
	return nil, errors.New("RELEASE_UNKNOWN_REQUIRES_DARWIN")
}

// releaseUnknownMove reports that the release recovery move requires macOS.
func releaseUnknownMove(fromDir, from, toDir, to string) error {
	return errors.New("RELEASE_UNKNOWN_REQUIRES_DARWIN")
}
