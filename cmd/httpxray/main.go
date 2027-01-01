// Command httpxray turns httpx output files into ranked, categorised findings.
// It reads and writes local files and has no networking code.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/8GROPHY/httpxray/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
