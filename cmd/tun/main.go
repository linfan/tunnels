// Command tun is the tunnel mesh CLI: instance modes, key management and the
// HTTP API client commands.
package main

import (
	"os"

	"tun/internal/cli"
)

func main() {
	os.Exit(cli.Run(cli.Env{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Getenv: os.Getenv,
		Args:   os.Args[1:],
	}))
}
