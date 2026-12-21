// Package main contains pomerium
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/version"
	zero_cmd "github.com/pomerium/pomerium/internal/zero/cmd"
	"github.com/pomerium/pomerium/pkg/cmd/pomerium"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
	_ "github.com/pomerium/pomerium/pkg/zero/bootstrapwriters/filesystem"
	_ "github.com/pomerium/pomerium/pkg/zero/bootstrapwriters/k8s"
)

func main() {
	convertOldStyleFlags()
	var configFile string
	root := &cobra.Command{
		Use: "pomerium",
		Version: fmt.Sprintf("%s\nenvoy version %s (%s)",
			version.FullVersion(), files.Lockfile().Version, files.EmbeddedEnvoyLicenseIdentifierOrError()),
		SilenceUsage: true,
	}
	root.SetVersionTemplate(versionTemplate())
	root.AddCommand(zero_cmd.BuildRootCmd())
	root.AddCommand(health.BuildHealthCommand())
	root.AddCommand(buildValidateCmd(&configFile))
	root.AddCommand(buildInspectCmd(&configFile))
	root.PersistentFlags().StringVar(&configFile, "config", "", "Specify configuration file location")
	log.SetLevel(zerolog.InfoLevel)

	sigCtx := contextutil.SetupSignals(context.Background())
	ctx := trace.NewContext(sigCtx, trace.NewSyncClient(nil))
	defer func() {
		if err := trace.ShutdownContext(ctx); err != nil {
			log.Error().Err(err).Send()
		}
	}()
	runFn := run
	if zero_cmd.IsManagedMode(configFile) {
		runFn = zero_cmd.Run
	}
	root.RunE = func(_ *cobra.Command, _ []string) error {
		defer log.Ctx(ctx).Info().Msg("cmd/pomerium: exiting")
		return runFn(ctx, configFile)
	}

	if err := root.ExecuteContext(ctx); err != nil {
		log.Fatal().Err(err).Msg("cmd/pomerium")
	}
}

func run(ctx context.Context, configFile string) error {
	var src config.Source

	src, err := config.NewFileOrEnvironmentSource(ctx, configFile, files.Lockfile().Version)
	if err != nil {
		return err
	}

	return pomerium.Run(ctx, src)
}

func buildValidateCmd(configFile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Validate configuration offline without opening network or bucket connections",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := config.LoadOptionsFromConfig(*configFile); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "configuration valid")
			return nil
		},
	}
}

func buildInspectCmd(configFile *string) *cobra.Command {
	var socketPath, outputFormat string
	cmd := &cobra.Command{
		Use:   "inspect",
		Short: "Inspect local revisions, deadlines, route generations, and blocked reasons over the 0600 Unix socket",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if outputFormat != "" && outputFormat != "json" {
				return fmt.Errorf("unsupported output format %q (use json)", outputFormat)
			}
			sp := socketPath
			if sp == "" && *configFile != "" {
				if opts, err := config.LoadOptionsFromConfig(*configFile); err == nil {
					sp = opts.InspectSocketPath
				}
			}
			raw, err := pomerium.FetchInspect(cmd.Context(), sp)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(raw)
			return err
		},
	}
	cmd.Flags().StringVar(&socketPath, "socket", "", "Path to Pomerium's 0600 inspect Unix socket")
	cmd.Flags().StringVarP(&outputFormat, "output", "o", "json", "Output format (json)")
	return cmd
}

// Converts the "-config" and "-version" single-dash style flags to the
// equivalent "--config" and "--version" flags compatible with cobra. These
// are the only two flags that existed previously, so we don't need to check
// for any others.
func convertOldStyleFlags() {
	for i, arg := range os.Args {
		var found bool
		if arg == "-config" || strings.HasPrefix(arg, "-config=") {
			found = true
			fmt.Fprintln(os.Stderr, "Warning: syntax '-config' is deprecated, use '--config' instead")
		} else if arg == "-version" {
			found = true
			// don't log a warning here, since it could interfere with tools that
			// parse the -version output
		}
		if found {
			os.Args[i] = "-" + arg
		}
	}
}

func versionTemplate() string {
	name, url := version.License()
	return "{{.Version}}\n" + fmt.Sprintf("Licensed under the terms of the %s: %s\n", name, url)
}
