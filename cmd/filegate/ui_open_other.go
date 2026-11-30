//go:build !darwin

// Web UI launcher stub for hosts other than macOS.
package main

// openUI reports that launching the local UI is unavailable on this host.
func openUI(string) bool { return false }
