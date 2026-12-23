package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/aits/workstation/internal/cli"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	app := cli.NewApp()
	os.Exit(app.Run(ctx, os.Args[1:]))
}
