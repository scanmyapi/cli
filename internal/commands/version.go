package commands

import "runtime"

// Version is this build's version: "dev" unless the Makefile stamps it with
// -ldflags "-X scanmyapi/cli/internal/commands.Version=...".
var Version = "dev"

// ReleaseRepository is stamped by the release builder. Source builds leave it
// empty so they can check versions without replacing their own binary.
var ReleaseRepository = ""

// RunnerImage is stamped into release binaries alongside Version. Releases
// use a fully qualified, digest-pinned image; local builds keep the build hint.
var RunnerImage = ""

// KaliImage is the Kali adjunct image a release binary starts for --kali,
// stamped the same way. Empty means a local build: the image is built by hand.
var KaliImage = ""

// cmdVersion prints the build and the platform it runs on — the first thing to
// ask for in a bug report.
func cmdVersion(e *Env, args []string) int {
	fs := e.newFlagSet("version")
	if _, err := parse(fs, args); err != nil {
		return e.parseFailed("version", fs, err)
	}
	e.printf("scanmyapi %s (%s/%s, %s)\n", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	return ExitOK
}
