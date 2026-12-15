package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/fxserver"
)

func runRuntimeInstall(args []string) error {
	options := flag.NewFlagSet("runtime-install", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data volume directory")
	pin := fxserver.CertifiedLegacy()
	options.StringVar(&pin.Channel, "channel", pin.Channel, "Legacy Linux publisher channel")
	options.IntVar(&pin.Build, "build", pin.Build, "approved FXServer build")
	options.StringVar(&pin.SHA256, "sha256", pin.SHA256, "approved archive SHA-256")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 {
		return errors.New("runtime-install takes only named options")
	}
	instance, err := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
	if err != nil {
		return err
	}
	defer instance.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	runtime, err := fxserver.Install(ctx, instance.Root, pin)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(runtime)
}
