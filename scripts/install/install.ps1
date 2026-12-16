# sshc installer for Windows (PowerShell 5.1 and PowerShell 7+)
# Usage: irm https://github.com/bestony/sshc/releases/latest/download/install.ps1 | iex

function Invoke-SshcInstaller {
    param(
        [object[]]$RawArgs = @(),
        [string]$ScriptPath = ''
    )

    $isScriptFile = -not [string]::IsNullOrEmpty($ScriptPath)

    # First check: ConstrainedLanguage mode (AppLocker / WDAC) before calling any .NET APIs.
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        $langMode = $ExecutionContext.SessionState.LanguageMode
        Write-Warning "Error [policy]: PowerShell is running in $langMode mode (AppLocker/WDAC); automated installation cannot run."
        Write-Host "Manual installation steps:"
        Write-Host "  1. Download sshc_<version>_windows_amd64.zip (or arm64) and checksums.txt from https://github.com/bestony/sshc/releases/latest"
        Write-Host "  2. Verify SHA-256 with: Get-FileHash sshc_<version>_windows_amd64.zip -Algorithm SHA256"
        Write-Host "  3. Extract sshc.exe into %LOCALAPPDATA%\Programs\sshc\bin and add that folder to your user PATH."
        $global:LASTEXITCODE = 1
        if ($isScriptFile) { exit 1 }
        return
    }

    # Reject non-Windows PowerShell 7+.
    if ((Test-Path -Path 'Variable:IsWindows') -and (-not $IsWindows)) {
        [Console]::Error.WriteLine('Error [platform]: install.ps1 is for Windows only.')
        [Console]::Error.WriteLine('Next step: On Linux or macOS, run: curl -fsSL https://github.com/bestony/sshc/releases/latest/download/install.sh | sh')
        $global:LASTEXITCODE = 1
        if ($isScriptFile) { exit 1 }
        return
    }

    $ErrorActionPreference = 'Stop'
    $defaultDownloadBase = 'https://github.com/bestony/sshc'
    $releasesPageUrl = 'https://github.com/bestony/sshc/releases'
    $markerBegin = '# >>> sshc installer >>>'
    $markerEnd = '# <<< sshc installer <<<'

    $useColor = $false
    try {
        if ([string]::IsNullOrEmpty($env:NO_COLOR) -and (-not [Console]::IsErrorRedirected)) {
            if ($PSVersionTable.PSVersion.Major -ge 7 -or (-not [string]::IsNullOrEmpty($env:WT_SESSION))) {
                $useColor = $true
            }
        }
    } catch {
        $useColor = $false
    }

    $esc = [char]27
    function Write-Info([string]$Msg) {
        if ($useColor) {
            [Console]::Out.WriteLine("$esc[1;34m==>$esc[0m $Msg")
        } else {
            [Console]::Out.WriteLine("==> $Msg")
        }
    }

    function Write-Ok([string]$Msg) {
        if ($useColor) {
            [Console]::Out.WriteLine("$esc[1;32mOK:$esc[0m $Msg")
        } else {
            [Console]::Out.WriteLine("OK: $Msg")
        }
    }

    function Write-WarnLine([string]$Msg) {
        if ($useColor) {
            [Console]::Error.WriteLine("$esc[1;33mWarning:$esc[0m $Msg")
        } else {
            [Console]::Error.WriteLine("Warning: $Msg")
        }
    }

    function Fail-Exit([int]$Code, [string]$Step, [string]$Msg, [string]$Hint = '') {
        if ($useColor) {
            [Console]::Error.WriteLine("$esc[1;31mError [$Step]:$esc[0m $Msg")
        } else {
            [Console]::Error.WriteLine("Error [$Step]: $Msg")
        }
        if (-not [string]::IsNullOrEmpty($Hint)) {
            [Console]::Error.WriteLine("Next step: $Hint")
        }
        throw "__SSHC_EXIT__:$Code"
    }

    function Fail-Checksum([string]$FileName, [string]$Expected, [string]$Actual, [string]$Hint = '') {
        [Console]::Error.WriteLine("checksum mismatch: $FileName (expected $Expected, got $Actual)")
        if (-not [string]::IsNullOrEmpty($Hint)) {
            [Console]::Error.WriteLine("Next step: $Hint")
        }
        throw '__SSHC_EXIT__:1'
    }

    function Test-Truthy([string]$Val) {
        if ([string]::IsNullOrEmpty($Val)) { return $false }
        switch ($Val.Trim().ToLowerInvariant()) {
            '1' { return $true }
            'true' { return $true }
            'yes' { return $true }
            default { return $false }
        }
    }

    function Test-StableSemVer([string]$Raw) {
        if ([string]::IsNullOrEmpty($Raw)) { return $false }
        $clean = $Raw
        if ($clean.StartsWith('v')) { $clean = $clean.Substring(1) }
        return ($clean -cmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')
    }

    function Compare-SemVer([string]$A, [string]$B) {
        $pa = $A.Split('.')
        $pb = $B.Split('.')
        for ($i = 0; $i -lt 3; $i++) {
            $va = [int]$pa[$i]
            $vb = [int]$pb[$i]
            if ($va -lt $vb) { return -1 }
            if ($va -gt $vb) { return 1 }
        }
        return 0
    }

    function Normalize-WinPath([string]$P) {
        if ([string]::IsNullOrEmpty($P)) { return '' }
        $trimmed = $P.Trim()
        if ($trimmed -eq '') { return '' }
        try {
            $full = [System.IO.Path]::GetFullPath($trimmed)
        } catch {
            $full = $trimmed
        }
        if ($full.Length -gt 3) {
            $full = $full.TrimEnd('\', '/')
        }
        return $full
    }

    function Test-UnderDir([string]$BaseDir, [string]$TargetPath) {
        $b = (Normalize-WinPath $BaseDir).ToLowerInvariant()
        $t = (Normalize-WinPath $TargetPath).ToLowerInvariant()
        if ([string]::IsNullOrEmpty($b) -or [string]::IsNullOrEmpty($t)) { return $false }
        if ($t -eq $b) { return $true }
        return $t.StartsWith($b + '\')
    }

    function Show-Usage {
        $helpText = @"
Usage:
  irm https://github.com/bestony/sshc/releases/latest/download/install.ps1 | iex
  & ([scriptblock]::Create((irm https://github.com/bestony/sshc/releases/latest/download/install.ps1))) [OPTIONS]

Options:
  -Version X.Y.Z      Install a specific stable release (vX.Y.Z also accepted; env: SSHC_VERSION)
  -Dir PATH           Installation directory (env: SSHC_INSTALL_DIR)
  -Arch ARCH          Override detected architecture: amd64 or arm64 (env: SSHC_ARCH)
  -NoModifyPath       Do not modify user PATH (env: SSHC_NO_MODIFY_PATH=1)
  -NoCompletions      Skip PowerShell profile completion setup (env: SSHC_NO_COMPLETIONS=1)
  -Force              Reinstall even if up to date or another sshc exists in PATH (env: SSHC_FORCE=1)
  -Yes                Non-interactive mode for CI (env: SSHC_YES=1)
  -Uninstall          Remove sshc binary, PATH entry, profile snippet, and install record
  -Help               Show this help message

Environment:
  SSHC_DOWNLOAD_BASE  Override download base URL (mirror or local file server)
  XDG_STATE_HOME      Override state directory for install.json (default: %USERPROFILE%\.local\state)
  NO_COLOR            Disable colored output when non-empty
"@
        [Console]::Out.WriteLine($helpText)
    }

    function Get-NativeWindowsArch([string]$OverrideArch) {
        $raw = $OverrideArch
        if ([string]::IsNullOrEmpty($raw)) {
            $regKey = $null
            $baseKey = $null
            try {
                try {
                    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                        [Microsoft.Win32.RegistryHive]::LocalMachine,
                        [Microsoft.Win32.RegistryView]::Registry64
                    )
                } catch {
                    $baseKey = [Microsoft.Win32.Registry]::LocalMachine
                }
                $regKey = $baseKey.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $false)
                if ($null -ne $regKey) {
                    $val = $regKey.GetValue('PROCESSOR_ARCHITECTURE', $null)
                    if ($null -ne $val) {
                        $raw = [string]$val
                    }
                }
            } catch {
                $raw = ''
            } finally {
                if ($null -ne $regKey) { $regKey.Dispose() }
                if ($null -ne $baseKey -and ($baseKey -ne [Microsoft.Win32.Registry]::LocalMachine)) { $baseKey.Dispose() }
            }
            if ([string]::IsNullOrEmpty($raw)) {
                $raw = $env:PROCESSOR_ARCHITECTURE
            }
        }

        switch ($raw.Trim().ToLowerInvariant()) {
            'amd64' { return 'amd64' }
            'x86_64' { return 'amd64' }
            'arm64' { return 'arm64' }
            'aarch64' { return 'arm64' }
            default {
                Fail-Exit 1 'platform' "Unsupported Windows architecture: $raw" 'sshc releases support amd64 and arm64 only (override with -Arch amd64|arm64 if detection is wrong).'
            }
        }
    }

    function Get-UserHomeDir {
        if (-not [string]::IsNullOrEmpty($env:USERPROFILE)) {
            return (Normalize-WinPath $env:USERPROFILE)
        }
        $p = [Environment]::GetFolderPath('UserProfile')
        if (-not [string]::IsNullOrEmpty($p)) {
            return (Normalize-WinPath $p)
        }
        if (-not [string]::IsNullOrEmpty($env:HOME)) {
            return (Normalize-WinPath $env:HOME)
        }
        Fail-Exit 1 'env' 'Unable to determine user home directory (USERPROFILE is not set).' 'Set USERPROFILE and retry.'
    }

    function Resolve-StatePaths([string]$UserHome) {
        $stateBase = $env:XDG_STATE_HOME
        if ([string]::IsNullOrEmpty($stateBase) -or (-not [System.IO.Path]::IsPathRooted($stateBase))) {
            $stateBase = Join-Path $UserHome '.local\state'
        }
        $stateDir = Normalize-WinPath (Join-Path $stateBase 'sshc')
        $sshDir = Normalize-WinPath (Join-Path $UserHome '.ssh')
        if (Test-UnderDir $sshDir $stateDir) {
            Fail-Exit 1 'state' "Refusing to store install.json inside SSH directory: $stateDir" 'Set XDG_STATE_HOME outside %USERPROFILE%\.ssh and retry.'
        }
        return @{
            StateDir      = $stateDir
            InstallRecord = (Join-Path $stateDir 'install.json')
        }
    }

    function Read-InstallRecord([string]$Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            return $null
        }
        try {
            $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
            if ($raw.Length -gt 0 -and $raw[0] -eq [char]0xFEFF) {
                $raw = $raw.Substring(1)
            }
            $obj = $raw | ConvertFrom-Json
            return $obj
        } catch {
            return $null
        }
    }

    function Set-PrivateWindowsAcl([string]$Path, [bool]$IsDirectory) {
        try {
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            if ($IsDirectory) {
                $acl = New-Object System.Security.AccessControl.DirectorySecurity
                $acl.SetAccessRuleProtection($true, $false)
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $sid,
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
                    [System.Security.AccessControl.PropagationFlags]::None,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                $acl.AddAccessRule($rule)
                Set-Acl -LiteralPath $Path -AclObject $acl
            } else {
                $acl = New-Object System.Security.AccessControl.FileSecurity
                $acl.SetAccessRuleProtection($true, $false)
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $sid,
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    [System.Security.AccessControl.InheritanceFlags]::None,
                    [System.Security.AccessControl.PropagationFlags]::None,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )
                $acl.AddAccessRule($rule)
                Set-Acl -LiteralPath $Path -AclObject $acl
            }
        } catch {
            # Best-effort on restricted filesystems; do not abort completed install.
        }
    }

    function Write-InstallRecordAtomic([string]$StateDir, [string]$RecordPath, [hashtable]$Data) {
        if (-not (Test-Path -LiteralPath $StateDir -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $StateDir -Force)
        }
        Set-PrivateWindowsAcl -Path $StateDir -IsDirectory $true

        $ordered = [ordered]@{
            schema_version     = 1
            installer          = 'install.ps1'
            version            = [string]$Data.version
            os                 = 'windows'
            arch               = [string]$Data.arch
            install_dir        = [string]$Data.install_dir
            binary_path        = [string]$Data.binary_path
            path_modified      = [bool]$Data.path_modified
            rc_files           = @()
            profile_files      = @($Data.profile_files)
            windows_path_entry = [string]$Data.windows_path_entry
            completion_files   = @()
            man_dir            = ''
            man_files          = @()
            installed_at       = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        $json = ($ordered | ConvertTo-Json -Depth 5) -replace "`r`n", "`n"
        if (-not $json.EndsWith("`n")) { $json += "`n" }

        $tmpRec = Join-Path $StateDir (".install.json.tmp.$PID")
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tmpRec, $json, $utf8NoBom)
        Set-PrivateWindowsAcl -Path $tmpRec -IsDirectory $false
        Move-Item -LiteralPath $tmpRec -Destination $RecordPath -Force
    }

    function Get-PkgManagerHint([string]$CandidatePath) {
        $norm = $CandidatePath.Replace('\', '/').ToLowerInvariant()
        if ($norm.Contains('/scoop/apps/') -or $norm.Contains('/scoop/shims/')) {
            return 'scoop update sshc'
        }
        if ($norm.Contains('/microsoft/winget/packages/') -or $norm.Contains('/microsoft/winget/links/') -or $norm.Contains('/winget/packages/')) {
            return 'winget upgrade bestony.sshc'
        }
        if (-not [string]::IsNullOrEmpty($env:SCOOP)) {
            if (Test-UnderDir $env:SCOOP $CandidatePath) { return 'scoop update sshc' }
        }
        if (-not [string]::IsNullOrEmpty($env:SCOOP_GLOBAL)) {
            if (Test-UnderDir $env:SCOOP_GLOBAL $CandidatePath) { return 'scoop update sshc' }
        }
        return ''
    }

    function Test-PathConflict([object]$Record, [bool]$Force) {
        if ($Force) { return }
        $recBin = ''
        if ($null -ne $Record -and (-not [string]::IsNullOrEmpty([string]$Record.binary_path))) {
            $recBin = (Normalize-WinPath ([string]$Record.binary_path)).ToLowerInvariant()
        }

        $pathEnv = $env:Path
        if ([string]::IsNullOrEmpty($pathEnv)) { return }
        foreach ($entry in $pathEnv.Split(';')) {
            $dir = $entry.Trim().Trim('"')
            if ([string]::IsNullOrEmpty($dir)) { continue }
            $expandedDir = [Environment]::ExpandEnvironmentVariables($dir)
            foreach ($exeName in @('sshc.exe', 'sshc.cmd', 'sshc.bat')) {
                $cand = Join-Path $expandedDir $exeName
                if (Test-Path -LiteralPath $cand -PathType Leaf) {
                    $candNorm = (Normalize-WinPath $cand).ToLowerInvariant()
                    if (-not [string]::IsNullOrEmpty($recBin) -and $candNorm -eq $recBin) {
                        continue
                    }
                    $hintCmd = Get-PkgManagerHint $cand
                    if (-not [string]::IsNullOrEmpty($hintCmd)) {
                        Fail-Exit 1 'conflict' "Found existing sshc at $cand (managed outside this installer)." "Upgrade with '$hintCmd', or re-run with -Force to install a separate copy."
                    } else {
                        Fail-Exit 1 'conflict' "Found existing sshc at $cand that was not installed by this installer." 'Upgrade it via its original package manager, remove it, or re-run with -Force.'
                    }
                }
            }
        }
    }

    function Resolve-LatestVersion([string]$DownloadBase) {
        $latestUrl = "$DownloadBase/releases/latest"
        $finalUri = ''
        try {
            $resp = Invoke-WebRequest -Uri $latestUrl -Method Head -MaximumRedirection 10 -UseBasicParsing
            if ($null -ne $resp.BaseResponse -and $null -ne $resp.BaseResponse.ResponseUri) {
                $finalUri = $resp.BaseResponse.ResponseUri.AbsoluteUri
            } elseif ($null -ne $resp.BaseResponse -and $null -ne $resp.BaseResponse.RequestMessage -and $null -ne $resp.BaseResponse.RequestMessage.RequestUri) {
                $finalUri = $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
            }
        } catch {
            try {
                $resp = Invoke-WebRequest -Uri $latestUrl -Method Get -MaximumRedirection 10 -UseBasicParsing
                if ($null -ne $resp.BaseResponse -and $null -ne $resp.BaseResponse.ResponseUri) {
                    $finalUri = $resp.BaseResponse.ResponseUri.AbsoluteUri
                } elseif ($null -ne $resp.BaseResponse -and $null -ne $resp.BaseResponse.RequestMessage -and $null -ne $resp.BaseResponse.RequestMessage.RequestUri) {
                    $finalUri = $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
                }
            } catch {
                Fail-Exit 1 'version' "Failed to resolve latest release from $latestUrl ($($_.Exception.Message))." "Check network connectivity or pass -Version X.Y.Z. Releases: $releasesPageUrl"
            }
        }

        if (-not [string]::IsNullOrEmpty($finalUri)) {
            $cleanUri = ($finalUri -split '[?#]')[0].TrimEnd('/')
            $tag = ($cleanUri -split '/')[-1]
            if ($tag.StartsWith('v') -and (Test-StableSemVer $tag)) {
                return $tag.Substring(1)
            }
        }
        Fail-Exit 1 'version' "Failed to extract release version tag from $latestUrl (got: $finalUri)." "Pass -Version X.Y.Z or check $releasesPageUrl"
    }

    function Find-ChecksumInManifest([string]$ManifestPath, [string]$ArchiveName) {
        $lines = [System.IO.File]::ReadAllLines($ManifestPath, [System.Text.Encoding]::UTF8)
        $matchesFound = @()
        for ($i = 0; $i -lt $lines.Length; $i++) {
            $line = $lines[$i]
            if ($i -eq 0 -and $line.Length -gt 0 -and $line[0] -eq [char]0xFEFF) {
                $line = $line.Substring(1)
            }
            $line = $line.TrimEnd("`r")
            if ($line -cmatch '^([0-9a-fA-F]{64})\s+(.+)$') {
                if ($Matches[2] -ceq $ArchiveName) {
                    $matchesFound += $Matches[1].ToLowerInvariant()
                }
            }
        }
        if ($matchesFound.Count -ne 1) {
            return $null
        }
        return $matchesFound[0]
    }

    function Broadcast-EnvironmentChange {
        try {
            if (-not ('SshcNative.EnvNotifier' -as [type])) {
                Add-Type -Namespace 'SshcNative' -Name 'EnvNotifier' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(
    System.IntPtr hWnd, uint Msg, System.UIntPtr wParam, string lParam,
    uint fuFlags, uint uTimeout, out System.UIntPtr lpdwResult);
'@
            }
            $res = [System.UIntPtr]::Zero
            [void][SshcNative.EnvNotifier]::SendMessageTimeout(
                [System.IntPtr]0xffff, 0x001A, [System.UIntPtr]::Zero, 'Environment', 0x0002, 1000, [ref]$res
            )
        } catch {
            # Best-effort notification.
        }
    }

    function Update-UserPathRegistry([string]$TargetDir, [string]$Action) {
        # Action: 'add' or 'remove'. Reads/writes HKCU\Environment Path without expanding %...% tokens.
        $normTarget = (Normalize-WinPath $TargetDir).ToLowerInvariant()
        $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if ($null -eq $envKey) {
            Fail-Exit 1 'path' 'Unable to open HKCU\Environment registry key.' "Add $TargetDir to your user PATH manually."
        }
        try {
            $rawVal = $envKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $hasExisting = ($null -ne $rawVal)
            $origKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($hasExisting) {
                try { $origKind = $envKey.GetValueKind('Path') } catch { $origKind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
            }
            $rawStr = if ($hasExisting) { [string]$rawVal } else { '' }
            $parts = @()
            if (-not [string]::IsNullOrEmpty($rawStr)) {
                foreach ($p in $rawStr.Split(';')) {
                    if (-not [string]::IsNullOrEmpty($p)) {
                        $parts += $p
                    }
                }
            }

            $changed = $false
            if ($Action -eq 'add') {
                $exists = $false
                foreach ($p in $parts) {
                    $exp = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
                    if ((Normalize-WinPath $exp).ToLowerInvariant() -eq $normTarget) {
                        $exists = $true
                        break
                    }
                }
                if (-not $exists) {
                    $parts += $TargetDir
                    $changed = $true
                }
            } elseif ($Action -eq 'remove') {
                $kept = @()
                foreach ($p in $parts) {
                    $exp = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"'))
                    if ((Normalize-WinPath $exp).ToLowerInvariant() -eq $normTarget) {
                        $changed = $true
                        continue
                    }
                    $kept += $p
                }
                $parts = $kept
            }

            if ($changed) {
                $newVal = ($parts -join ';')
                $writeKind = $origKind
                if ($writeKind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -and $newVal.Contains('%')) {
                    $writeKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
                }
                if ($writeKind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -and $writeKind -ne [Microsoft.Win32.RegistryValueKind]::String) {
                    $writeKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
                }
                $envKey.SetValue('Path', $newVal, $writeKind)
                Broadcast-EnvironmentChange
            }
            return $changed
        } finally {
            $envKey.Dispose()
        }
    }

    function Update-SessionPath([string]$TargetDir, [string]$Action) {
        $normTarget = (Normalize-WinPath $TargetDir).ToLowerInvariant()
        $parts = @()
        if (-not [string]::IsNullOrEmpty($env:Path)) {
            foreach ($p in $env:Path.Split(';')) {
                if (-not [string]::IsNullOrEmpty($p)) { $parts += $p }
            }
        }
        if ($Action -eq 'add') {
            $exists = $false
            foreach ($p in $parts) {
                if ((Normalize-WinPath $p.Trim().Trim('"')).ToLowerInvariant() -eq $normTarget) {
                    $exists = $true
                    break
                }
            }
            if (-not $exists) {
                $env:Path = ($TargetDir + ';' + ($parts -join ';')).TrimEnd(';')
            }
        } elseif ($Action -eq 'remove') {
            $kept = @()
            foreach ($p in $parts) {
                if ((Normalize-WinPath $p.Trim().Trim('"')).ToLowerInvariant() -eq $normTarget) {
                    continue
                }
                $kept += $p
            }
            $env:Path = ($kept -join ';')
        }
    }

    function Get-ProfileAllHostsPath([string]$UserHome) {
        if ($null -ne $PROFILE) {
            $p = [string]$PROFILE.CurrentUserAllHosts
            if (-not [string]::IsNullOrEmpty($p)) {
                return $p
            }
        }
        $docs = [Environment]::GetFolderPath('MyDocuments')
        if ([string]::IsNullOrEmpty($docs)) {
            $docs = Join-Path $UserHome 'Documents'
        }
        $sub = if ($PSVersionTable.PSVersion.Major -ge 7) { 'PowerShell' } else { 'WindowsPowerShell' }
        return (Join-Path (Join-Path $docs $sub) 'profile.ps1')
    }

    function Read-TextWithEncoding([string]$FilePath) {
        $rawBytes = [System.IO.File]::ReadAllBytes($FilePath)
        if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
            return @{
                Text     = [System.Text.Encoding]::UTF8.GetString($rawBytes, 3, $rawBytes.Length - 3)
                Encoding = (New-Object System.Text.UTF8Encoding($true))
            }
        }
        if ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) {
            return @{
                Text     = [System.Text.Encoding]::Unicode.GetString($rawBytes, 2, $rawBytes.Length - 2)
                Encoding = (New-Object System.Text.UnicodeEncoding($false, $true))
            }
        }
        if ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFE -and $rawBytes[1] -eq 0xFF) {
            return @{
                Text     = [System.Text.Encoding]::BigEndianUnicode.GetString($rawBytes, 2, $rawBytes.Length - 2)
                Encoding = (New-Object System.Text.UnicodeEncoding($true, $true))
            }
        }
        return @{
            Text     = [System.Text.Encoding]::UTF8.GetString($rawBytes)
            Encoding = (New-Object System.Text.UTF8Encoding($false))
        }
    }

    function Upsert-ProfileBlock([string]$ProfilePath, [string]$BlockContent) {
        $parentDir = Split-Path -Parent $ProfilePath
        if (-not [string]::IsNullOrEmpty($parentDir) -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
            [void](New-Item -ItemType Directory -Path $parentDir -Force)
        }

        $enc = New-Object System.Text.UTF8Encoding($false)
        $eol = "`r`n"
        $existingText = ''
        if (Test-Path -LiteralPath $ProfilePath -PathType Leaf) {
            $loaded = Read-TextWithEncoding $ProfilePath
            $existingText = [string]$loaded.Text
            $enc = $loaded.Encoding
            if ($existingText.Contains("`n") -and (-not $existingText.Contains("`r`n"))) {
                $eol = "`n"
            }
        }

        $blockLines = ($BlockContent -replace "`r`n", "`n").Split("`n")
        $blockFormatted = ($blockLines -join $eol)

        $newText = ''
        if ([string]::IsNullOrEmpty($existingText)) {
            $newText = $blockFormatted + $eol
        } else {
            $origLines = [System.Text.RegularExpressions.Regex]::Split($existingText, "`r?`n")
            $hadTrailingNewline = $existingText.EndsWith("`n")
            if ($hadTrailingNewline -and $origLines.Length -gt 0 -and $origLines[$origLines.Length - 1] -eq '') {
                $origLines = $origLines[0..($origLines.Length - 2)]
            }
            $outLines = New-Object System.Collections.Generic.List[string]
            $inBlk = $false
            $replaced = $false
            foreach ($line in $origLines) {
                if ((-not $replaced) -and ($line -eq $markerBegin)) {
                    $inBlk = $true
                    foreach ($bl in $blockLines) { $outLines.Add($bl) }
                    $replaced = $true
                    continue
                }
                if ($inBlk) {
                    if ($line -eq $markerEnd) { $inBlk = $false }
                    continue
                }
                $outLines.Add($line)
            }
            if (-not $replaced) {
                foreach ($bl in $blockLines) { $outLines.Add($bl) }
            }
            $newText = ($outLines -join $eol) + $eol
        }

        $tmpFile = Join-Path $parentDir ('.' + (Split-Path -Leaf $ProfilePath) + ".tmp.$PID")
        [System.IO.File]::WriteAllText($tmpFile, $newText, $enc)
        Move-Item -LiteralPath $tmpFile -Destination $ProfilePath -Force
    }

    function Remove-ProfileBlock([string]$ProfilePath) {
        if (-not (Test-Path -LiteralPath $ProfilePath -PathType Leaf)) { return }
        $loaded = Read-TextWithEncoding $ProfilePath
        $existingText = [string]$loaded.Text
        $enc = $loaded.Encoding
        if ((-not $existingText.Contains($markerBegin)) -or (-not $existingText.Contains($markerEnd))) {
            return
        }
        $eol = if ($existingText.Contains("`r`n")) { "`r`n" } else { "`n" }
        $origLines = [System.Text.RegularExpressions.Regex]::Split($existingText, "`r?`n")
        $hadTrailing = $existingText.EndsWith("`n")
        if ($hadTrailing -and $origLines.Length -gt 0 -and $origLines[$origLines.Length - 1] -eq '') {
            $origLines = $origLines[0..($origLines.Length - 2)]
        }

        $outLines = New-Object System.Collections.Generic.List[string]
        $inBlk = $false
        foreach ($line in $origLines) {
            if ((-not $inBlk) -and ($line -eq $markerBegin)) {
                $inBlk = $true
                continue
            }
            if ($inBlk) {
                if ($line -eq $markerEnd) { $inBlk = $false }
                continue
            }
            $outLines.Add($line)
        }
        $newText = if ($outLines.Count -eq 0) { '' } else { ($outLines -join $eol) + $eol }
        $parentDir = Split-Path -Parent $ProfilePath
        $tmpFile = Join-Path $parentDir ('.' + (Split-Path -Leaf $ProfilePath) + ".tmp.$PID")
        [System.IO.File]::WriteAllText($tmpFile, $newText, $enc)
        Move-Item -LiteralPath $tmpFile -Destination $ProfilePath -Force
    }

    $tmpDir = ''
    $stagedBin = ''
    $origProgress = $ProgressPreference
    $exitCode = 0

    try {
        # Parse options (CLI flags override environment variables).
        $optVersion = if ($null -ne $env:SSHC_VERSION) { [string]$env:SSHC_VERSION } else { '' }
        $optDir = if ($null -ne $env:SSHC_INSTALL_DIR) { [string]$env:SSHC_INSTALL_DIR } else { '' }
        $optArch = if ($null -ne $env:SSHC_ARCH) { [string]$env:SSHC_ARCH } else { '' }
        $optNoModifyPath = Test-Truthy $env:SSHC_NO_MODIFY_PATH
        $optNoCompletions = Test-Truthy $env:SSHC_NO_COMPLETIONS
        $optForce = Test-Truthy $env:SSHC_FORCE
        $optYes = Test-Truthy $env:SSHC_YES
        $optUninstall = $false
        $optHelp = $false

        $i = 0
        while ($i -lt $RawArgs.Count) {
            $arg = [string]$RawArgs[$i]
            $key = $arg
            $inlineVal = $null
            $hasInline = $false
            if ($arg -match '^(--?[A-Za-z][A-Za-z0-9-]*)[:=](.*)$') {
                $key = $Matches[1]
                $inlineVal = $Matches[2]
                $hasInline = $true
            }
            $normKey = $key.TrimStart('-').ToLowerInvariant()
            switch ($normKey) {
                'version' {
                    if ($hasInline) {
                        $val = $inlineVal
                    } elseif (($i + 1) -lt $RawArgs.Count) {
                        $i++
                        $val = [string]$RawArgs[$i]
                    } else {
                        Fail-Exit 2 'args' 'Missing value for -Version.' 'Pass a stable version such as -Version 1.2.3.'
                    }
                    if ([string]::IsNullOrEmpty($val)) {
                        Fail-Exit 2 'args' 'Missing value for -Version.' 'Pass a stable version such as -Version 1.2.3.'
                    }
                    $optVersion = $val
                }
                'dir' {
                    if ($hasInline) {
                        $val = $inlineVal
                    } elseif (($i + 1) -lt $RawArgs.Count) {
                        $i++
                        $val = [string]$RawArgs[$i]
                    } else {
                        Fail-Exit 2 'args' 'Missing value for -Dir.' 'Pass a target directory such as -Dir C:\Tools\sshc.'
                    }
                    if ([string]::IsNullOrEmpty($val)) {
                        Fail-Exit 2 'args' 'Missing value for -Dir.' 'Pass a target directory such as -Dir C:\Tools\sshc.'
                    }
                    $optDir = $val
                }
                'arch' {
                    if ($hasInline) {
                        $val = $inlineVal
                    } elseif (($i + 1) -lt $RawArgs.Count) {
                        $i++
                        $val = [string]$RawArgs[$i]
                    } else {
                        Fail-Exit 2 'args' 'Missing value for -Arch.' 'Pass amd64 or arm64.'
                    }
                    if ([string]::IsNullOrEmpty($val)) {
                        Fail-Exit 2 'args' 'Missing value for -Arch.' 'Pass amd64 or arm64.'
                    }
                    $optArch = $val
                }
                'nomodifypath' { $optNoModifyPath = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'no-modify-path' { $optNoModifyPath = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'nocompletions' { $optNoCompletions = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'no-completions' { $optNoCompletions = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'force' { $optForce = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'yes' { $optYes = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'uninstall' { $optUninstall = if ($hasInline) { Test-Truthy $inlineVal } else { $true } }
                'help' { $optHelp = $true }
                'h' { $optHelp = $true }
                '?' { $optHelp = $true }
                default {
                    Fail-Exit 2 'args' "Unknown option or argument: $arg" 'Run with -Help to see supported options.'
                }
            }
            $i++
        }

        if ($optHelp) {
            Show-Usage
            $exitCode = 0
        } else {
            if (-not [string]::IsNullOrEmpty($optVersion)) {
                if (-not (Test-StableSemVer $optVersion)) {
                    Fail-Exit 2 'args' "Invalid version format: $optVersion" 'Use stable semantic version X.Y.Z (optional leading v), e.g. 1.2.3.'
                }
                if ($optVersion.StartsWith('v')) { $optVersion = $optVersion.Substring(1) }
            }

            $userHome = Get-UserHomeDir
            $statePaths = Resolve-StatePaths $userHome
            $stateDir = $statePaths.StateDir
            $recordPath = $statePaths.InstallRecord
            $record = Read-InstallRecord $recordPath

            $localAppData = $env:LOCALAPPDATA
            if ([string]::IsNullOrEmpty($localAppData)) {
                $localAppData = Join-Path $userHome 'AppData\Local'
            }
            $defaultInstallDir = Normalize-WinPath (Join-Path $localAppData 'Programs\sshc\bin')

            if (-not [string]::IsNullOrEmpty($optDir)) {
                $installDir = Normalize-WinPath ([Environment]::ExpandEnvironmentVariables($optDir))
            } elseif ($null -ne $record -and (-not [string]::IsNullOrEmpty([string]$record.install_dir))) {
                $installDir = Normalize-WinPath ([string]$record.install_dir)
            } else {
                $installDir = $defaultInstallDir
            }
            $targetBin = Join-Path $installDir 'sshc.exe'

            if ($optUninstall) {
                if ($null -ne $record) {
                    Write-Info "Uninstalling sshc using record $recordPath"
                    $recBin = [string]$record.binary_path
                    if (-not [string]::IsNullOrEmpty($recBin)) {
                        foreach ($f in @($recBin, "$recBin.old")) {
                            if (Test-Path -LiteralPath $f -PathType Leaf) {
                                Remove-Item -LiteralPath $f -Force
                                Write-Info "Removed $f"
                            }
                        }
                    }
                    $winPathEntry = [string]$record.windows_path_entry
                    if (-not [string]::IsNullOrEmpty($winPathEntry)) {
                        [void](Update-UserPathRegistry -TargetDir $winPathEntry -Action 'remove')
                        Update-SessionPath -TargetDir $winPathEntry -Action 'remove'
                        Write-Info "Removed $winPathEntry from user PATH"
                    }
                    if ($null -ne $record.profile_files) {
                        foreach ($pf in @($record.profile_files)) {
                            if (-not [string]::IsNullOrEmpty([string]$pf)) {
                                Remove-ProfileBlock ([string]$pf)
                                Write-Info "Cleaned PowerShell profile $pf"
                            }
                        }
                    }
                    if (Test-Path -LiteralPath $recordPath -PathType Leaf) {
                        Remove-Item -LiteralPath $recordPath -Force
                        Write-Info "Removed install record $recordPath"
                    }
                } else {
                    Write-WarnLine "Install record not found at $recordPath; removing binary from default location only."
                    foreach ($f in @($targetBin, "$targetBin.old")) {
                        if (Test-Path -LiteralPath $f -PathType Leaf) {
                            Remove-Item -LiteralPath $f -Force
                            Write-Info "Removed $f"
                        }
                    }
                    Write-Info "Manual cleanup if previously configured: remove '$installDir' from user PATH and remove '# >>> sshc installer >>>' from `$PROFILE.CurrentUserAllHosts."
                }

                $cfgBase = $env:XDG_CONFIG_HOME
                if ([string]::IsNullOrEmpty($cfgBase) -or (-not [System.IO.Path]::IsPathRooted($cfgBase))) {
                    $cfgBase = Join-Path $userHome '.config'
                }
                Write-Ok 'sshc uninstall complete.'
                Write-Info 'User data was preserved (delete manually if no longer needed):'
                [Console]::Out.WriteLine("  - $(Join-Path $userHome '.ssh\config')")
                [Console]::Out.WriteLine("  - $(Join-Path $cfgBase 'sshc\config.toml')")
                [Console]::Out.WriteLine("  - $(Join-Path $stateDir 'backups')")
                [Console]::Out.WriteLine("  - Saved passwords in Windows Credential Manager (use 'sshc pass rm' before uninstalling if you wish to remove them)")
                $exitCode = 0
            } else {
                $targetArch = Get-NativeWindowsArch $optArch
                Test-PathConflict -Record $record -Force $optForce

                # Check write access on target install directory without elevating.
                if (Test-Path -LiteralPath $installDir -PathType Leaf) {
                    Fail-Exit 1 'permissions' "Install path exists and is a file: $installDir" 'Choose a directory with -Dir PATH.'
                }

                $isMirror = -not [string]::IsNullOrEmpty($env:SSHC_DOWNLOAD_BASE)
                $downloadBase = if ($isMirror) { $env:SSHC_DOWNLOAD_BASE.TrimEnd('/') } else { $defaultDownloadBase }
                if ($downloadBase -match '^https://') {
                    try {
                        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                    } catch {}
                } elseif ($downloadBase -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$)') {
                    # Loopback HTTP permitted for local testing.
                } else {
                    Fail-Exit 1 'download' "Refusing insecure non-HTTPS download base: $downloadBase" 'Use an https:// URL for SSHC_DOWNLOAD_BASE.'
                }

                if ($isMirror) {
                    if ($useColor) {
                        [Console]::Out.WriteLine("$esc[1;33mWarning:$esc[0m Using custom download base ($downloadBase); checksums.txt will also be downloaded from this mirror.")
                    } else {
                        [Console]::Out.WriteLine("Warning: Using custom download base ($downloadBase); checksums.txt will also be downloaded from this mirror.")
                    }
                }

                $ProgressPreference = 'SilentlyContinue'

                if (-not [string]::IsNullOrEmpty($optVersion)) {
                    $targetVersion = $optVersion
                } else {
                    Write-Info 'Resolving latest stable sshc release'
                    $targetVersion = Resolve-LatestVersion $downloadBase
                }

                # Check existing installed version for idempotent skip / upgrade / downgrade.
                if ($null -ne $record -and (Test-Path -LiteralPath $targetBin -PathType Leaf)) {
                    $recVer = [string]$record.version
                    $recBin = [string]$record.binary_path
                    $recArch = [string]$record.arch
                    $sameArch = [string]::IsNullOrEmpty($recArch) -or ($recArch.ToLowerInvariant() -eq $targetArch.ToLowerInvariant())
                    if ((Normalize-WinPath $recBin).ToLowerInvariant() -eq $targetBin.ToLowerInvariant() -and (Test-StableSemVer $recVer)) {
                        $cmp = Compare-SemVer $targetVersion $recVer
                        if ($cmp -eq 0 -and $sameArch -and (-not $optForce)) {
                            # If execution policy now allows completions and $PROFILE lacks our block yet, configure it without re-downloading.
                            if (-not $optNoCompletions) {
                                $effPol = (Get-ExecutionPolicy).ToString()
                                if ($effPol -in @('RemoteSigned', 'Unrestricted', 'Bypass')) {
                                    $targetProf = Get-ProfileAllHostsPath $userHome
                                    $hasBlock = $false
                                    if (Test-Path -LiteralPath $targetProf -PathType Leaf) {
                                        $existingProf = [string](Read-TextWithEncoding $targetProf).Text
                                        if ($existingProf.Contains($markerBegin) -and $existingProf.Contains($markerEnd)) {
                                            $hasBlock = $true
                                        }
                                    }
                                    if (-not $hasBlock) {
                                        $compBlk = @"
$markerBegin
if (Get-Command sshc -ErrorAction SilentlyContinue) { sshc completion powershell | Out-String | Invoke-Expression }
$markerEnd
"@
                                        try {
                                            Upsert-ProfileBlock -ProfilePath $targetProf -BlockContent $compBlk
                                            $pFiles = New-Object System.Collections.Generic.List[string]
                                            if ($null -ne $record.profile_files) {
                                                foreach ($pf in @($record.profile_files)) {
                                                    if (-not [string]::IsNullOrEmpty([string]$pf)) { $pFiles.Add([string]$pf) }
                                                }
                                            }
                                            if (-not $pFiles.Contains($targetProf)) { $pFiles.Add($targetProf) }
                                            Write-InstallRecordAtomic -StateDir $stateDir -RecordPath $recordPath -Data @{
                                                version            = $recVer
                                                arch               = $targetArch
                                                install_dir        = $installDir
                                                binary_path        = $targetBin
                                                path_modified      = [bool]$record.path_modified
                                                profile_files      = @($pFiles)
                                                windows_path_entry = [string]$record.windows_path_entry
                                            }
                                            Write-Info "Added PowerShell completion snippet to $targetProf"
                                        } catch {
                                            Write-WarnLine "Failed to update PowerShell profile ${targetProf}: $($_.Exception.Message)"
                                        }
                                    }
                                }
                            }
                            Write-Ok "sshc $targetVersion is already up to date at $targetBin (use -Force to reinstall)."
                            $exitCode = 0
                            throw '__SSHC_EXIT__:0'
                        } elseif ($cmp -lt 0) {
                            Write-Info "Downgrading sshc from $recVer to $targetVersion"
                        } elseif ($cmp -gt 0) {
                            Write-Info "Upgrading sshc from $recVer to $targetVersion"
                        }
                    }
                }

                $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sshc-install-" + [System.Guid]::NewGuid().ToString('N'))
                [void](New-Item -ItemType Directory -Path $tmpDir -Force)

                $archiveName = "sshc_${targetVersion}_windows_${targetArch}.zip"
                $archiveUrl = "$downloadBase/releases/download/v${targetVersion}/${archiveName}"
                $checksumsUrl = "$downloadBase/releases/download/v${targetVersion}/checksums.txt"
                $archivePath = Join-Path $tmpDir $archiveName
                $checksumsPath = Join-Path $tmpDir 'checksums.txt'

                Write-Info "Downloading $archiveName (v$targetVersion)"
                try {
                    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing
                } catch {
                    Fail-Exit 1 'download' "Failed to download $archiveUrl ($($_.Exception.Message))." "Verify release v$targetVersion exists for windows/$targetArch at $releasesPageUrl"
                }
                try {
                    Invoke-WebRequest -Uri $checksumsUrl -OutFile $checksumsPath -UseBasicParsing
                } catch {
                    Fail-Exit 1 'download' "Failed to download $checksumsUrl ($($_.Exception.Message))." "Verify release v$targetVersion exists at $releasesPageUrl"
                }

                Write-Info 'Verifying SHA-256 checksum'
                $expectedSha = Find-ChecksumInManifest $checksumsPath $archiveName
                if ([string]::IsNullOrEmpty($expectedSha)) {
                    Fail-Exit 1 'verify' "Checksum entry not found for $archiveName in checksums.txt." "Check $checksumsUrl or download from $releasesPageUrl"
                }
                $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actualSha -ne $expectedSha) {
                    Fail-Checksum $archiveName $expectedSha $actualSha "Temporary files were cleaned up. Retry or verify at $releasesPageUrl/tag/v$targetVersion"
                }

                $extractDir = Join-Path $tmpDir 'extract'
                [void](New-Item -ItemType Directory -Path $extractDir -Force)
                $extractedBin = Join-Path $extractDir 'sshc.exe'
                # Use .NET ZipFile directly instead of Expand-Archive (which is a .psm1 script
                # module and cannot auto-load in PowerShell 7 under Restricted execution policy).
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
                try {
                    $entry = $zip.Entries | Where-Object { $_.FullName -eq 'sshc.exe' } | Select-Object -First 1
                    if ($null -eq $entry) {
                        Fail-Exit 1 'extract' "Archive $archiveName did not contain sshc.exe." "Download manually from $releasesPageUrl/tag/v$targetVersion"
                    }
                    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $extractedBin, $true)
                } finally {
                    $zip.Dispose()
                }
                if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
                    Fail-Exit 1 'extract' "Failed to extract sshc.exe from $archiveName." "Download manually from $releasesPageUrl/tag/v$targetVersion"
                }

                Write-Info "Installing sshc $targetVersion to $targetBin"
                if (Test-Path -LiteralPath $targetBin -PathType Container) {
                    Fail-Exit 1 'permissions' "Target binary path exists and is a directory: $targetBin" 'Remove the directory or choose a different -Dir PATH.'
                }
                if (Test-Path -LiteralPath $recordPath -PathType Container) {
                    Fail-Exit 1 'state' "Install record path exists and is a directory: $recordPath" "Remove $recordPath and retry."
                }
                try {
                    if (-not (Test-Path -LiteralPath $stateDir -PathType Container)) {
                        [void](New-Item -ItemType Directory -Path $stateDir -Force)
                    }
                    $stateProbe = Join-Path $stateDir (".sshc-write-test.$PID")
                    [System.IO.File]::WriteAllText($stateProbe, '')
                    Remove-Item -LiteralPath $stateProbe -Force -ErrorAction SilentlyContinue
                } catch {
                    Fail-Exit 1 'state' "Unable to write install state in ${stateDir}: $($_.Exception.Message)" 'Set XDG_STATE_HOME to a writable directory outside .ssh and retry.'
                }
                try {
                    if (-not (Test-Path -LiteralPath $installDir -PathType Container)) {
                        [void](New-Item -ItemType Directory -Path $installDir -Force)
                    }
                } catch {
                    Fail-Exit 1 'permissions' "Unable to create directory ${installDir}: $($_.Exception.Message)" 'Choose a writable directory with -Dir PATH.'
                }

                # Clean up leftover sshc.exe.old from a prior running-binary upgrade.
                $oldBackup = "$targetBin.old"
                if (Test-Path -LiteralPath $oldBackup -PathType Leaf) {
                    try { Remove-Item -LiteralPath $oldBackup -Force -ErrorAction Stop } catch {}
                }

                $stagedBin = Join-Path $installDir (".sshc.exe.tmp.$PID")
                try {
                    Copy-Item -LiteralPath $extractedBin -Destination $stagedBin -Force
                } catch {
                    Fail-Exit 1 'permissions' "Unable to write into ${installDir}: $($_.Exception.Message)" 'Choose a writable directory with -Dir PATH.'
                }

                try {
                    Move-Item -LiteralPath $stagedBin -Destination $targetBin -Force
                } catch {
                    if (Test-Path -LiteralPath $targetBin -PathType Leaf) {
                        try {
                            Move-Item -LiteralPath $targetBin -Destination $oldBackup -Force
                            Move-Item -LiteralPath $stagedBin -Destination $targetBin -Force
                            Write-Info "Existing sshc.exe was in use; moved old copy to $oldBackup (will be removed on next install/uninstall)."
                        } catch {
                            Fail-Exit 1 'permissions' "Unable to replace ${targetBin}: $($_.Exception.Message)" 'Close running sshc instances or choose a different -Dir PATH.'
                        }
                    } else {
                        Fail-Exit 1 'permissions' "Unable to move binary to ${targetBin}: $($_.Exception.Message)" 'Choose a writable directory with -Dir PATH.'
                    }
                }
                $stagedBin = ''

                # Update user-level PATH unless -NoModifyPath.
                $pathModified = $false
                $recordedWinPathEntry = ''
                if ($null -ne $record -and (-not [string]::IsNullOrEmpty([string]$record.windows_path_entry))) {
                    $recordedWinPathEntry = [string]$record.windows_path_entry
                }

                if ($optNoModifyPath) {
                    Write-Info "Skipping user PATH modification (-NoModifyPath); add manually: $installDir"
                } else {
                    if (-not [string]::IsNullOrEmpty($recordedWinPathEntry) -and (Normalize-WinPath $recordedWinPathEntry).ToLowerInvariant() -ne $installDir.ToLowerInvariant()) {
                        [void](Update-UserPathRegistry -TargetDir $recordedWinPathEntry -Action 'remove')
                        Update-SessionPath -TargetDir $recordedWinPathEntry -Action 'remove'
                        $recordedWinPathEntry = ''
                    }
                    $regChanged = Update-UserPathRegistry -TargetDir $installDir -Action 'add'
                    if ($regChanged) {
                        $pathModified = $true
                        $recordedWinPathEntry = $installDir
                        Write-Info "Added $installDir to user PATH (HKCU\Environment)"
                    } elseif (-not [string]::IsNullOrEmpty($recordedWinPathEntry)) {
                        $pathModified = $true
                    }
                    Update-SessionPath -TargetDir $installDir -Action 'add'
                }

                # PowerShell completion setup (respecting execution policy; NEVER calls Set-ExecutionPolicy).
                $profileFiles = New-Object System.Collections.Generic.List[string]
                if ($null -ne $record -and $null -ne $record.profile_files) {
                    foreach ($prevPf in @($record.profile_files)) {
                        if (-not [string]::IsNullOrEmpty([string]$prevPf)) {
                            $profileFiles.Add([string]$prevPf)
                        }
                    }
                }

                if ($optNoCompletions) {
                    Write-Info 'Skipping PowerShell completions (-NoCompletions)'
                } else {
                    $effectivePolicy = (Get-ExecutionPolicy).ToString()
                    $gpoScope = ''
                    try {
                        $policyList = Get-ExecutionPolicy -List
                        foreach ($item in $policyList) {
                            if (($item.Scope -eq 'MachinePolicy' -or $item.Scope -eq 'UserPolicy') -and ($item.ExecutionPolicy.ToString() -ne 'Undefined')) {
                                $gpoScope = "$($item.Scope)=$($item.ExecutionPolicy)"
                                break
                            }
                        }
                    } catch {}

                    if ($effectivePolicy -in @('RemoteSigned', 'Unrestricted', 'Bypass')) {
                        $targetProfile = Get-ProfileAllHostsPath $userHome
                        $compBlock = @"
$markerBegin
if (Get-Command sshc -ErrorAction SilentlyContinue) { sshc completion powershell | Out-String | Invoke-Expression }
$markerEnd
"@
                        try {
                            Upsert-ProfileBlock -ProfilePath $targetProfile -BlockContent $compBlock
                            if (-not $profileFiles.Contains($targetProfile)) {
                                $profileFiles.Add($targetProfile)
                            }
                            Write-Info "Added PowerShell completion snippet to $targetProfile"
                            if ($PSVersionTable.PSVersion.Major -ge 7) {
                                Write-Info 'Note: Windows PowerShell 5.1 uses a separate profile ($HOME\Documents\WindowsPowerShell\profile.ps1); run this installer in PowerShell 5.1 if you want completions there too.'
                            } else {
                                Write-Info 'Note: PowerShell 7 uses a separate profile ($HOME\Documents\PowerShell\profile.ps1); run this installer in pwsh if you want completions there too.'
                            }
                        } catch {
                            Write-WarnLine "Failed to update PowerShell profile ${targetProfile}: $($_.Exception.Message); continuing without rollback."
                        }
                    } else {
                        $gpoNote = if (-not [string]::IsNullOrEmpty($gpoScope)) { " (enforced by Group Policy: $gpoScope)" } else { '' }
                        Write-Info "PowerShell completions were not added to `$PROFILE because the current execution policy is $effectivePolicy$gpoNote; sshc.exe itself works without script execution permissions."
                        Write-Info 'To enable PowerShell completions later, you may run: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned'
                    }
                }

                Write-Info "Note: Windows does not include man; use 'sshc help <command>' for full documentation."

                Write-InstallRecordAtomic -StateDir $stateDir -RecordPath $recordPath -Data @{
                    version            = $targetVersion
                    arch               = $targetArch
                    install_dir        = $installDir
                    binary_path        = $targetBin
                    path_modified      = $pathModified
                    profile_files      = @($profileFiles)
                    windows_path_entry = $recordedWinPathEntry
                }

                # Post-install shadowing and ssh availability checks.
                $resolvedCmd = Get-Command sshc -ErrorAction SilentlyContinue
                if ($null -ne $resolvedCmd -and (-not [string]::IsNullOrEmpty($resolvedCmd.Source))) {
                    if ((Normalize-WinPath $resolvedCmd.Source).ToLowerInvariant() -ne $targetBin.ToLowerInvariant()) {
                        Write-WarnLine "Another sshc binary appears earlier in PATH: $($resolvedCmd.Source) (installed: $targetBin). Adjust PATH order so $installDir comes first."
                    }
                }

                if ($null -eq (Get-Command ssh -ErrorAction SilentlyContinue)) {
                    Write-Info 'Note: OpenSSH client (ssh) was not found in PATH. Config editing works without ssh; install OpenSSH Client in Windows Optional Features when you need connect/exec.'
                }

                Write-Ok "Installed sshc $targetVersion to $targetBin"
                if ($optYes) { $null = $optYes }
                $exitCode = 0
            }
        }
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match '^__SSHC_EXIT__:(\d+)$') {
            $exitCode = [int]$Matches[1]
        } else {
            [Console]::Error.WriteLine("Error [install]: $msg")
            $exitCode = 1
        }
    } finally {
        $ProgressPreference = $origProgress
        if (-not [string]::IsNullOrEmpty($stagedBin) -and (Test-Path -LiteralPath $stagedBin)) {
            try { Remove-Item -LiteralPath $stagedBin -Force } catch {}
        }
        if (-not [string]::IsNullOrEmpty($tmpDir) -and (Test-Path -LiteralPath $tmpDir)) {
            try { Remove-Item -LiteralPath $tmpDir -Recurse -Force } catch {}
        }
    }

    $global:LASTEXITCODE = $exitCode
    if ($isScriptFile) {
        exit $exitCode
    }
    return
}

Invoke-SshcInstaller -RawArgs $args -ScriptPath $PSCommandPath
