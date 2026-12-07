//go:build cli

package main

import (
	"Picocrypt-NG/internal/cli"
	"os"
)

// run is the CLI-only entry point.
// This build excludes all GUI dependencies (Fyne, OpenGL, etc.) and can run
// on headless systems without graphics hardware.
func run(startupErr error) {
	os.Exit(cli.RunCLIOnly(version, startupErr))
}
