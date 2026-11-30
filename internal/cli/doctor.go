package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/flanksource/recon/internal/engines"
)

func newDoctorCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Verify every engine's local installation and dependencies",
		Long: "Checks that all discovery and scan engines can start and that the local\n" +
			"Nuclei template corpus is readable. It does not install tools or run scans.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			provisioner := engines.NewProvisioner(binDir)
			all := allEngines()
			failed := 0
			for _, engine := range all {
				if err := cmd.Context().Err(); err != nil {
					return err
				}
				details, err := provisioner.Check(cmd.Context(), engine.Spec)
				if err != nil {
					cmd.Printf("FAIL %s: %v\n", engine.Name, err)
					failed++
					continue
				}
				cmd.Printf("OK   %s: %s\n", engine.Name, details)
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d engine checks failed", failed, len(all))
			}
			return nil
		},
	}
}
