package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
)

// WarningItem is an alias to schema.WarningItem shared across CLI responses.
type WarningItem = schema.WarningItem

func errorCommandLabel(cmd *cobra.Command) string {
	if cmd == nil || cmd.Parent() == nil {
		return "sshc"
	}
	label := commandPathLabel(cmd)
	if label == "" {
		return "sshc"
	}
	return label
}

func writeEnvelopeOK[T any](w io.Writer, o *options, command string, data T, extraWarnings []WarningItem) error {
	warnings := make([]WarningItem, 0, len(extraWarnings))
	if o != nil && !o.configWarningsEmitted && len(o.configWarnings) > 0 {
		warnings = append(warnings, o.structuredConfigWarnings()...)
		o.configWarningsEmitted = true
	}
	warnings = append(warnings, extraWarnings...)
	return json.NewEncoder(w).Encode(schema.Envelope[T]{
		Schema:   schema.EnvelopeV1,
		Command:  command,
		OK:       true,
		Data:     &data,
		Warnings: warnings,
	})
}

func writeEnvelopeErrorWithData[T any](w io.Writer, o *options, command string, data T, code, message string, extraWarnings []WarningItem) error {
	warnings := make([]WarningItem, 0, len(extraWarnings))
	if o != nil && !o.configWarningsEmitted && len(o.configWarnings) > 0 {
		warnings = append(warnings, o.structuredConfigWarnings()...)
		o.configWarningsEmitted = true
	}
	warnings = append(warnings, extraWarnings...)
	return json.NewEncoder(w).Encode(schema.Envelope[T]{
		Schema:  schema.EnvelopeV1,
		Command: command,
		OK:      false,
		Data:    &data,
		Error: &schema.ErrorDetail{
			Code:    code,
			Message: message,
		},
		Warnings: warnings,
	})
}

func writeEnvelopeError(opts options, stdout, stderr io.Writer, command, code, message string, exitCode int) int {
	if command == "" {
		command = "sshc"
	}
	if opts.jsonMode() {
		warnings := []WarningItem{}
		if !opts.configWarningsEmitted && len(opts.configWarnings) > 0 && command != "settings set" && command != "settings unset" {
			warnings = opts.structuredConfigWarnings()
		}
		_ = json.NewEncoder(stdout).Encode(schema.Envelope[struct{}]{
			Schema:  schema.EnvelopeV1,
			Command: command,
			OK:      false,
			Data:    nil,
			Error: &schema.ErrorDetail{
				Code:    code,
				Message: message,
			},
			Warnings: warnings,
		})
	} else {
		opts.emitConfigWarnings(stderr)
		if opts.errTheme != nil {
			message = opts.errTheme.ErrorText(message)
		}
		_, _ = fmt.Fprintln(stderr, message)
	}
	return exitCode
}
