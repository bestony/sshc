package cli

import (
	"fmt"
	"io"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

func newVersionCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "version",
		Short:         "Show version information",
		Annotations:   map[string]string{"zh": "显示版本信息"},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.Flags().BoolP("help", "h", false, "Show help")
	return cmd
}

func (o options) renderVersion(v version.SemVer, out io.Writer) error {
	if o.jsonMode() {
		return writeEnvelopeOK(out, &o, "version", schema.VersionData{
			Name:    "sshc",
			Version: v.String(),
		}, nil)
	}
	_, err := fmt.Fprintf(out, "sshc %s\n%s: %s\n",
		v.String(),
		o.local("JSON schema", "JSON schema 版本"),
		version.SchemaVersion,
	)
	return err
}
