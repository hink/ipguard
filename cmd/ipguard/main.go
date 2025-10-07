package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"btgg_ipguard/internal/config"
	"btgg_ipguard/internal/logger"
	"btgg_ipguard/internal/runtime"

	// register built-in modules
	_ "btgg_ipguard/internal/modules/asn"
)

func main() {
	var configPath string
	var jsonLogPath string
	var timeout time.Duration

	flag.StringVar(&configPath, "config", "./config.json", "path to configuration file")
	flag.StringVar(&jsonLogPath, "json-log", "", "optional path to write JSON logs")
	flag.DurationVar(&timeout, "timeout", 2*time.Minute, "max duration for a run")
	flag.Parse()

	if err := ensureNft(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	consoleLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	var loggers []*slog.Logger
	loggers = append(loggers, consoleLogger)

	var jsonFile *os.File
	if jsonLogPath != "" {
		jsonFile, err = os.OpenFile(jsonLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to open json log file: %v\n", err)
			os.Exit(1)
		}
		defer jsonFile.Close()
		jsonLogger := slog.New(slog.NewJSONHandler(jsonFile, &slog.HandlerOptions{Level: slog.LevelInfo}))
		loggers = append(loggers, jsonLogger)
	}

	lg := logger.New(loggers...)

	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	runner, err := runtime.New(cfg, lg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize runtime: %v\n", err)
		os.Exit(1)
	}

	summaries, runErr := runner.Run(ctx)
	closeErr := runner.Close()

	for _, s := range summaries {
		if s.Err != nil {
			fmt.Fprintf(os.Stdout, "[ERROR] %s: %v\n", s.Description, s.Err)
			continue
		}
		fmt.Fprintln(os.Stdout, s.Message)
	}

	if closeErr != nil {
		fmt.Fprintf(os.Stderr, "failed to close runtime: %v\n", closeErr)
	}

	if runErr != nil {
		fmt.Fprintf(os.Stderr, "run completed with errors: %v\n", runErr)
		os.Exit(1)
	}
	if closeErr != nil {
		os.Exit(1)
	}
}

func ensureNft() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nftables is required: install nftables (package usually named 'nftables') and ensure 'nft' is on PATH")
	}
	return nil
}
