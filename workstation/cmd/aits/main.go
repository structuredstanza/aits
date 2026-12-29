package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/aits/workstation/internal/cli"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if Version != "" && Version != "0.1.0" {
		cli.Version = Version
	}
	app := cli.NewApp()
	os.Exit(app.Run(ctx, os.Args[1:]))
}
