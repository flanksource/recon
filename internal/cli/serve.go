package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/flanksource/recon"
	"github.com/flanksource/recon/internal/auth"
	"github.com/flanksource/recon/internal/db"
	"github.com/flanksource/recon/internal/engines/scan/nuclei"
	"github.com/flanksource/recon/internal/server"
	"github.com/flanksource/recon/internal/store"
)

func newServeCommand() *cobra.Command {
	var (
		port            int
		host            string
		scanConcurrency int
		namespace       string
		dev             bool
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the API and the web interface",
		Long: "Serves every entity as REST with an OpenAPI description at\n" +
			"/api/openapi.json — the same operations this CLI exposes, from the same\n" +
			"declaration.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			namespace = strings.TrimSpace(namespace)
			if namespace == "" {
				return fmt.Errorf("namespace must not be empty")
			}
			authConfig, err := auth.FromEnvironment(os.LookupEnv)
			if err != nil {
				return err
			}
			oidcConfig, err := auth.OIDCFromEnvironment(os.LookupEnv)
			if err != nil {
				return err
			}
			var signIn *auth.OIDC
			if oidcConfig.Enabled() {
				if authConfig.Enabled() {
					return errors.New("set the CLERK_ or the OIDC_ variables, not both")
				}
				if signIn, err = auth.NewOIDC(cmd.Context(), oidcConfig); err != nil {
					return err
				}
			}
			if err := scans.SetConcurrency(scanConcurrency); err != nil {
				return err
			}
			// Nuclei is linked in, so the thing that can be missing is not a
			// binary but its templates — and a scan with none matches nothing,
			// which looks like a clean run rather than a broken install.
			if err := nuclei.InstallTemplates(); err != nil {
				return err
			}
			return withDatabase(cmd.Context(), databaseOptions{}, func(handle *db.Handle) error {
				st := store.New(handle.Gorm)

				seeded, err := st.SeedDefaultProfiles(cmd.Context())
				if err != nil {
					return err
				}
				if seeded > 0 {
					cmd.Printf("seeded %d default engine profiles\n", seeded)
				}

				return serve(cmd, server.Config{
					Host: host, Port: port, Namespace: namespace, Auth: authConfig, OIDC: signIn, Store: st,
				}, dev)
			})
		},
	}

	cmd.Flags().IntVar(&port, "port", 8280, "port to listen on")
	cmd.Flags().StringVar(&host, "host", "localhost", "address to listen on")
	cmd.Flags().IntVar(&scanConcurrency, "scan-concurrency", 1, "maximum number of scans to run concurrently")
	cmd.Flags().StringVar(&namespace, "namespace", namespaceFromEnvironment(os.LookupEnv),
		"default Kubernetes namespace for secret references and catalogs (env NAMESPACE, then POD_NAMESPACE)")
	cmd.Flags().BoolVar(&dev, "dev", false,
		"serve the interface from a Vite dev server on a free port instead of the embedded build, so source changes appear without rebuilding")
	return cmd
}

// serve builds the mux and runs until the context is cancelled.
func serve(cmd *cobra.Command, config server.Config, dev bool) error {
	config.Root, config.Registry = cmd.Root(), registry
	config.Scans, config.Sweeps, config.Probes = scans, sweeps, liveness
	config.UI, config.UIDir = recon.UI, recon.UIDir

	if dev {
		// Started before the listener so a Vite that cannot come up fails the
		// command outright, rather than leaving the interface 502-ing behind an
		// API that looks healthy.
		target, stopVite, err := startVite(cmd.Context(), cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		defer stopVite()
		config.DevServer = target
		cmd.Printf("serving the web interface from vite at %s\n", target)

		// The report template is part of that working tree. Without this an
		// exported PDF would still come from the copy compiled into the binary,
		// so the report playground would preview an edit the export ignored.
		if dir, err := appDir(); err == nil {
			config.ReportSourceDir = filepath.Join(dir, "reports")
			cmd.Printf("rendering scan reports from %s\n", config.ReportSourceDir)
		}
	}

	handler := server.Handler(config)

	// A server that cannot bind must not fire scheduled scans.
	address := fmt.Sprintf("%s:%d", config.Host, config.Port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()

	ctx, cancel := context.WithCancel(cmd.Context())
	schedulesDone := make(chan struct{})
	go func() {
		defer close(schedulesDone)
		registry.RunSchedules(ctx)
	}()
	maintenanceDone := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		maintainGitCache(ctx, scans.GitCache, gitMaintenanceInterval)
	}()
	defer func() {
		cancel()
		<-schedulesDone
		<-maintenanceDone
	}()

	httpServer := &http.Server{
		Addr:    address,
		Handler: handler,
		// No WriteTimeout: it is an absolute deadline on the response, which
		// truncates a streaming endpoint mid-frame rather than timing out an
		// idle one.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-cmd.Context().Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()

	cmd.Printf("listening on http://%s\n", address)
	if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func namespaceFromEnvironment(lookup func(string) (string, bool)) string {
	for _, name := range []string{"NAMESPACE", "POD_NAMESPACE"} {
		if value, ok := lookup(name); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return "default"
}
