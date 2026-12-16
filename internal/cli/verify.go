package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/hosts"
)

const noVerifyFlagUsage = "Skip post-write ssh -G verification"

func (o *options) buildVerifyOptions(noVerify bool) hosts.VerifyOptions {
	if o == nil {
		return hosts.VerifyOptions{Disabled: noVerify}
	}
	return hosts.VerifyOptions{
		Disabled:    noVerify || !o.settings.VerifyWrite,
		AllowExec:   o.settings.AllowExec,
		RootConfig:  o.effectiveConfig(),
		SSHBinary:   o.settings.SSH,
		Timeout:     o.verifyTimeout,
		LookPath:    o.verifyLookPath,
		UserHomeDir: o.userHomeDir,
		RunSSH:      o.verifyRunSSH,
	}
}

func formatVerifyWarnings(o options, warns []hosts.VerifyWarning) []WarningItem {
	if len(warns) == 0 {
		return nil
	}
	items := make([]WarningItem, 0, len(warns))
	for _, w := range warns {
		code := w.Code
		if code == "" {
			code = "verify_skipped"
		}
		var msg string
		switch w.Reason {
		case hosts.VerifySkipSSHNotFound:
			bin := w.SSHBin
			if bin == "" {
				bin = "ssh"
			}
			if o.chinese() {
				msg = fmt.Sprintf("已跳过写后校验（verify_skipped）：未找到 %s 可执行文件", bin)
			} else {
				msg = fmt.Sprintf("Post-write verification skipped (verify_skipped): %s executable not found", bin)
			}
		case hosts.VerifySkipMatchExec:
			msg = o.local(
				"Post-write verification skipped (verify_skipped): configuration contains Match exec and allow_exec is not enabled",
				"已跳过写后校验（verify_skipped）：配置包含 Match exec 且未开启 allow_exec",
			)
		case hosts.VerifySkipTimeout:
			timeout := w.Timeout
			if timeout <= 0 {
				timeout = hosts.VerifyTimeout
			}
			if o.chinese() {
				if timeout%time.Second == 0 {
					msg = fmt.Sprintf("已跳过写后校验（verify_skipped）：ssh -G 超过 %d 秒超时", int(timeout/time.Second))
				} else {
					msg = fmt.Sprintf("已跳过写后校验（verify_skipped）：ssh -G 超过 %s 超时", timeout)
				}
			} else {
				msg = fmt.Sprintf("Post-write verification skipped (verify_skipped): ssh -G timed out after %s", timeout)
			}
		default:
			msg = o.local(
				"Post-write verification skipped (verify_skipped)",
				"已跳过写后校验（verify_skipped）",
			)
		}
		items = append(items, WarningItem{Code: code, Message: msg})
	}
	return items
}

func mapVerifyError(o options, command string, err error) (*cmdError, bool) {
	if err == nil {
		return nil, false
	}
	var rejected *hosts.ConfigRejectedError
	if errors.As(err, &rejected) {
		var b strings.Builder
		if rejected.MultiFile {
			b.WriteString(o.local(
				"ssh rejected the updated configuration; original files have been restored",
				"ssh 拒绝了写入后的配置，已自动恢复原文件",
			))
		} else {
			b.WriteString(o.local(
				"ssh rejected the updated configuration; original file has been restored",
				"ssh 拒绝了写入后的配置，已自动恢复原文件",
			))
		}
		if rejected.Line > 0 {
			if o.chinese() {
				fmt.Fprintf(&b, "（第 %d 行）", rejected.Line)
			} else {
				fmt.Fprintf(&b, " (line %d)", rejected.Line)
			}
		}
		if rejected.KeyPath != "" {
			displayKey := prettyPathWithHome(rejected.KeyPath, o.homeDir())
			if o.chinese() {
				fmt.Fprintf(&b, "；已生成的密钥保留在 %s", displayKey)
			} else {
				fmt.Fprintf(&b, "; generated key retained at %s", displayKey)
			}
		}
		if rejected.RemoteDone {
			b.WriteString(o.local(
				"; remote public key remains installed",
				"；远端公钥已部署保留",
			))
		}
		if rejected.SSHOutput != "" {
			if o.chinese() {
				b.WriteString("：")
			} else {
				b.WriteString(": ")
			}
			b.WriteString(rejected.SSHOutput)
		}
		return &cmdError{
			command:  command,
			code:     "config_rejected",
			message:  b.String(),
			exitCode: exitError,
		}, true
	}

	var rbFailed *hosts.RollbackFailedError
	if errors.As(err, &rbFailed) {
		backups := strings.Join(rbFailed.BackupPaths, ", ")
		var msg string
		if o.chinese() {
			msg = fmt.Sprintf("ssh 拒绝了写入后的配置，且自动回滚失败（%v）；备份文件保留在 %s", rbFailed.RollbackErr, backups)
			if rbFailed.SSHOutput != "" {
				msg += "：" + rbFailed.SSHOutput
			}
		} else {
			msg = fmt.Sprintf("ssh rejected the updated configuration and automatic rollback failed (%v); backup retained at %s", rbFailed.RollbackErr, backups)
			if rbFailed.SSHOutput != "" {
				msg += ": " + rbFailed.SSHOutput
			}
		}
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  msg,
			exitCode: exitError,
		}, true
	}

	return nil, false
}
