# Changelog / 更新日志

## [Unreleased]

- Scripts must pass `--yes` to `sshc rm`. With piped or redirected stdin, deletion now fails immediately without it. Previews still work with `--dry-run`.
- 脚本删除主机时请使用 `sshc rm <alias> --yes`。通过管道或文件提供标准输入时，缺少 `--yes` 会立即报错；`--dry-run` 仍可直接预览。

- Each archive includes a matching SPDX 2.3 JSON download. Verify both files with `checksums.txt`.
- 每个归档均有配套的 SPDX 2.3 JSON 附件，归档和 SBOM 均可通过 `checksums.txt` 校验。

- Download sshc for Windows, Linux, or macOS on amd64 and arm64. Each GitHub Release includes SHA-256 checksums for all six archives.
- Windows、Linux 和 macOS 用户可下载 amd64 或 arm64 版 sshc。每个 GitHub Release 均附有六个归档包的 SHA-256 校验值。
