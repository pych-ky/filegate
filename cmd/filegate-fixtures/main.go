// Entry point for running the FileGate fixture scenarios.
package main

import (
	"os"

	"filegate.local/filegate/internal/fixtures"
)

// main dispatches fixture scenarios and returns their exit status.
func main() { os.Exit(fixtures.Main(os.Args[1:])) }
