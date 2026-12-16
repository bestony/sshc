# Releasing sshc / 发布 sshc

1. In a PR, move the bilingual changes from `## [Unreleased]` in CHANGELOG.md into a section such as `## [1.2.3]`. Use the version exactly once. 合并前将本次中英文更新整理到唯一的版本标题下。
2. Check the snapshot in the PR. To run it locally with GoReleaser v2.20.6, use `goreleaser check` and `goreleaser release --snapshot --clean`. Then run `python3 scripts/release/archives.py --generate dist "$(jq -r .version dist/metadata.json)"`. 安装 `spdx-tools==0.8.3` 后，去掉 `--generate` 再运行一次可验证快照。
3. Tag the merged commit with the matching stable version. Example commands for version 1.2.3 are `git tag v1.2.3 <merged-commit>` and `git push origin v1.2.3`. 发布流程从标签读取日志，核对草稿中的十九个附件（六个归档、四个 Linux deb/rpm 包、六份 SBOM、两个一键安装脚本 `install.sh` / `install.ps1` 与 `checksums.txt`）及本地生成的 Homebrew 清单后公开。
4. If an upload fails, rerun the failed job with `gh run rerun <run-id> --failed`. 同标签重试将补齐草稿；已公开的冲突版本需要发布新的补丁版本。

## Verify a download / 校验下载

Choose windows, linux or darwin (macOS) and amd64 (x86-64) or arm64. Download the archive, its matching `<archive>.spdx.json`, optional installer script (`install.sh` or `install.ps1`), and `checksums.txt`. Each binary archive also bundles `completions/` (`sshc.bash`, `_sshc`, `sshc.fish`, `sshc.ps1`), and Linux `.deb`/`.rpm` packages install bash, zsh, and fish completions into standard system directories. The SPDX 2.3 document lists the Go module versions in that binary. 每个发布归档附带四种 shell 补全脚本并配有独立的 SPDX 2.3 依赖清单，Linux `.deb`/`.rpm` 包自动安装 bash/zsh/fish 补全，同次发布同时附带 `install.sh` 与 `install.ps1` 一键安装脚本。分别核对归档、原生包、安装脚本与 SBOM 的 SHA-256。

- Linux: `sha256sum sshc_1.2.3_linux_amd64.tar.gz sshc_1.2.3_linux_amd64.tar.gz.spdx.json install.sh`
- macOS: `shasum -a 256 sshc_1.2.3_darwin_arm64.tar.gz sshc_1.2.3_darwin_arm64.tar.gz.spdx.json install.sh`
- Windows PowerShell: `Get-FileHash sshc_1.2.3_windows_amd64.zip,sshc_1.2.3_windows_amd64.zip.spdx.json,install.ps1 -Algorithm SHA256`
