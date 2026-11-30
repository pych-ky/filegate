// Entry point for checking FileGate verification records.
package main

import (
	"filegate.local/filegate/internal/verification"
	"os"
)

// main runs the verification command and returns its exit status.
func main() { os.Exit(verification.VerifyMain(os.Args[1:])) }
