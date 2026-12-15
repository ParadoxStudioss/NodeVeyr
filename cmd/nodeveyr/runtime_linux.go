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

func runRuntimeConfigure(args []string) error {
	options := flag.NewFlagSet("runtime-configure", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data volume directory")
	var allocation fxserver.Allocation
	options.StringVar(&allocation.TCP, "tcp", "", "authorized game TCP address and port")
	options.StringVar(&allocation.UDP, "udp", "", "authorized game UDP address and port")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 {
		return errors.New("runtime-configure takes only named options")
	}
	instance, err := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
	if err != nil {
		return err
	}
	defer instance.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	config, err := fxserver.Configure(ctx, instance.Root, allocation)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(config)
}

func runConfigPreview(args []string) error {
	options := flag.NewFlagSet("config-preview", flag.ContinueOnError)
	directory := options.String("from", "", "copy of the existing server configuration directory")
	entry := options.String("entry", "server.cfg", "relative entry config in the copied directory")
	against := options.String("against-data", "", "optional NodeVeyr data directory for a read-only comparison")
	if err := options.Parse(args); err != nil {
		return err
	}
	if *directory == "" || options.NArg() != 0 {
		return errors.New("config-preview needs the copied configuration directory")
	}
	preview, err := fxserver.PreviewImport(*directory, *entry)
	if err != nil {
		return err
	}
	if *against != "" {
		runtime, err := fxserver.Active(*against)
		if err != nil {
			return err
		}
		current, err := fxserver.ReadConfig(*against, runtime)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Current  fxserver.GameConfig    `json:"current"`
			Proposed fxserver.ConfigPreview `json:"proposed"`
		}{current, preview})
	}
	return json.NewEncoder(os.Stdout).Encode(preview)
}
