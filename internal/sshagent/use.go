package sshagent

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// UseRequest configures sshc agent use execution.
type UseRequest struct {
	Agent      string
	Host       string
	Global     bool
	DryRun     bool
	Split      bool
	AllAliases bool
	Verify     hosts.VerifyOptions
	BackupKeep int
	ListOptions
}

// UseResult reports the planned or committed outcome of configuring IdentityAgent.
type UseResult struct {
	Agent          string                `json:"agent"`
	Scope          string                `json:"scope"` // "host" or "global"
	Alias          *string               `json:"alias"`
	File           string                `json:"file"`
	Line           int                   `json:"line"`
	IdentityAgent  string                `json:"identity_agent"`
	Changed        bool                  `json:"changed"`
	DryRun         bool                  `json:"dry_run"`
	Backup         *string               `json:"backup"`
	Diff           string                `json:"diff"`
	Warnings       []Warning             `json:"-"`
	VerifyWarnings []hosts.VerifyWarning `json:"-"`
}

// Use validates arguments, computes the platform-specific IdentityAgent value, plans the
// lossless ssh_config edit (--host or --global Host *), checks agent runtime status for
// non-fatal warnings, and either returns a dry-run diff or commits atomically with backup.
func Use(tree *sc.ConfigTree, req UseRequest) (*UseResult, error) {
	normAgent := strings.ToLower(strings.TrimSpace(req.Agent))
	targetOS := req.TargetOS
	if targetOS == "" {
		targetOS = defaultPlatformOS()
	}

	configVal, err := ConfigValueFor(normAgent, targetOS)
	if err != nil {
		return nil, err
	}

	hasHost := strings.TrimSpace(req.Host) != ""
	if hasHost == req.Global {
		return nil, &Error{Code: "invalid_usage", Detail: "specify exactly one of --host or --global"}
	}
	if req.Global && (req.Split || req.AllAliases) {
		return nil, &Error{Code: "invalid_usage", Detail: "--split and --all-aliases cannot be combined with --global"}
	}

	if tree != nil {
		for _, diag := range tree.Diagnostics {
			if diag.Severity != sc.SeverityError {
				continue
			}
			detail := diag.Pos.String()
			if diag.Message != "" {
				detail = fmt.Sprintf("%s: %s", diag.Pos.String(), diag.Message)
			}
			if diag.Code == sc.ErrFilePermissionDenied {
				return nil, &Error{Code: "read_failed", Detail: detail, Err: fs.ErrPermission}
			}
			return nil, &Error{Code: "read_failed", Detail: detail}
		}
	}

	cat := hosts.Index(tree)
	cat.BackupKeep = req.BackupKeep
	var plan *hosts.Plan
	var line int
	var scope string
	var aliasPtr *string
	var warnings []Warning

	if req.Global {
		scope = "global"
		gp, err := cat.PlanGlobalOption("agent use", "IdentityAgent", configVal)
		if err != nil {
			return nil, mapHostErr(err, "read_failed")
		}
		plan = gp.Plan
		line = gp.Line
		if gp.MultipleHostStar {
			warnings = append(warnings, Warning{Code: "multiple_global_host_blocks", Detail: plan.File})
		}
	} else {
		scope = "host"
		alias := strings.TrimSpace(req.Host)
		aliasPtr = &alias
		b, err := cat.Find(alias)
		if err != nil {
			return nil, mapHostErr(err, "read_failed")
		}
		line = b.Section.Header.Pos().Line
		p, err := cat.Plan(hosts.Request{
			Command:    "set",
			Alias:      alias,
			Settings:   []hosts.Setting{{Key: "IdentityAgent", Value: configVal}},
			Split:      req.Split,
			AllAliases: req.AllAliases,
		})
		if err != nil {
			return nil, mapHostErr(err, "read_failed")
		}
		p.Command = "agent use"
		plan = p
	}

	if err := plan.Capture(); err != nil {
		return nil, mapHostErr(err, "read_failed")
	}

	// Platform-specific & runtime status warnings (non-fatal).
	if targetOS == "windows" && normAgent == Agent1Password {
		warnings = append(warnings, Warning{Code: "windows_1password_shared_pipe", Detail: WindowsOpenSSHPipe})
	}
	if listRes, listErr := List(req.ListOptions); listErr == nil {
		for _, a := range listRes.Agents {
			if a.Name == normAgent && a.Status != StatusRunning {
				warnings = append(warnings, Warning{Code: "agent_not_running", Detail: normAgent})
				break
			}
		}
	}

	if req.DryRun {
		return &UseResult{
			Agent:         normAgent,
			Scope:         scope,
			Alias:         aliasPtr,
			File:          plan.File,
			Line:          line,
			IdentityAgent: configVal,
			Changed:       false,
			DryRun:        true,
			Backup:        nil,
			Diff:          plan.Diff(),
			Warnings:      warnings,
		}, nil
	}

	plan.Verify = req.Verify
	backup, err := plan.Commit()
	if err != nil {
		var rejected *hosts.ConfigRejectedError
		if errors.As(err, &rejected) {
			return nil, rejected
		}
		var rbFailed *hosts.RollbackFailedError
		if errors.As(err, &rbFailed) {
			return nil, rbFailed
		}
		return nil, mapHostErr(err, "write_failed")
	}

	var backupPtr *string
	changed := backup != ""
	if backup != "" {
		backupPtr = &backup
	}
	return &UseResult{
		Agent:          normAgent,
		Scope:          scope,
		Alias:          aliasPtr,
		File:           plan.File,
		Line:           line,
		IdentityAgent:  configVal,
		Changed:        changed,
		DryRun:         false,
		Backup:         backupPtr,
		Diff:           "",
		Warnings:       warnings,
		VerifyWarnings: plan.VerifyWarnings,
	}, nil
}
