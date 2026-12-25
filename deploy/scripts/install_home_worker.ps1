<#
.SYNOPSIS
    Home-machine installer for ProofMesh Edge Verifier (pmev-worker) on Windows.

.DESCRIPTION
    Installs pmev-worker.exe into %LOCALAPPDATA%\pmev-worker\ for the current user only.
    No Administrator privileges and no Docker are required.

    Security guarantees:
    - Verifies the SHA-256 digest of pmev-worker.exe BEFORE executing or installing it.
    - Locks down %LOCALAPPDATA%\pmev-worker\{bin,config,state,cache} ACLs to the current user only.
    - Never accepts a Personal Access Token (PAT) via command-line arguments.
      After installation, enroll interactively via stdin:
        pmev-worker.exe enroll
    - Peer-to-peer (P2P) sharing stays DISABLED by default and is never enabled by this script.
      Opting into P2P in your local configuration exposes this machine's public IP address
      to other members' worker nodes (see docs/DECISIONS.md D37).

.PARAMETER BinaryPath
    Path to the local pmev-worker.exe binary to verify and install.

.PARAMETER ExpectedSha256
    Expected 64-character hexadecimal SHA-256 digest of BinaryPath (mandatory for install).

.PARAMETER ServerUrl
    Center edge server URL (https://..., or http://127.0.0.1... / http://[::1]... for local dev).

.PARAMETER LeanDir
    Optional path to a dedicated copy of the Lean toolchain directory (containing bin\lean.exe).
    On Windows, pmev-worker adds a read-only AppContainer ACE to this directory; use a dedicated copy.

.PARAMETER Toolchain
    Lean toolchain identifier paired with -LeanDir (default: leanprover/lean4:v4.36.0).

.PARAMETER TrustRootFile
    Optional path to a JSON file describing pack_trust_root (version, base_keys, base_threshold,
    extension_keys, extension_threshold, reserved_namespaces).

.PARAMETER TrustRootBaseUrl
    Optional HTTPS (or loopback HTTP) base URL serving signed trust-root rotation documents
    (v<N>.pmroot) for automatic key rotation and anti-withholding protection (O1 / D42).

.PARAMETER InstallTask
    Registers a per-user Windows Scheduled Task ("pmev-worker") to launch pmev-worker.exe start
    at user logon with limited (non-elevated) privileges.

.PARAMETER Uninstall
    Stops and removes the Scheduled Task and installed binary, keeping config, state, and cache.

.PARAMETER Purge
    Uninstalls and permanently removes config (including token), state (including trust-root ledger),
    and local CAS cache under %LOCALAPPDATA%\pmev-worker\.
#>

[CmdletBinding()]
param(
    [string]$BinaryPath = '',
    [string]$ExpectedSha256 = '',
    [string]$ServerUrl = '',
    [string]$LeanDir = '',
    [string]$Toolchain = 'leanprover/lean4:v4.36.0',
    [string]$TrustRootFile = '',
    [string]$TrustRootBaseUrl = '',
    [switch]$InstallTask,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$MaxBinaryBytes = 128 * 1024 * 1024
$MaxTrustRootBytes = 64 * 1024
$TaskName = 'pmev-worker'

function Fail {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Error -Message $Message -ErrorAction Stop
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )
    # In Windows PowerShell 5.1, redirecting stderr (2>&1) while $ErrorActionPreference = 'Stop'
    # turns any stderr line into an immediate terminating NativeCommandError before $LASTEXITCODE
    # can be inspected. Temporarily lower ErrorActionPreference inside try/finally.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $FilePath @ArgumentList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $text = ($raw | ForEach-Object { [string]$_ }) -join "`n"
    return [pscustomobject]@{
        ExitCode = $code
        Output   = $text.Trim()
    }
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        return $false
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-SafeUrl {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Fail "$Label must not be empty."
    }
    if ($Value.Length -gt 2048) {
        Fail "$Label exceeds 2048 characters."
    }
    if ($Value -match '[\x00-\x20\x7f\\]') {
        Fail "$Label must not contain whitespace, control characters, or backslashes."
    }
    $uri = $null
    if (-not [System.Uri]::TryCreate($Value, [System.UriKind]::Absolute, [ref]$uri)) {
        Fail "$Label must be an absolute URL."
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        Fail "$Label must not contain embedded credentials."
    }
    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        Fail "$Label must be a plain origin or path prefix without query or fragment."
    }
    $scheme = $uri.Scheme.ToLowerInvariant()
    if ($scheme -eq 'https') {
        return
    }
    if ($scheme -eq 'http') {
        $hostName = $uri.Host.ToLowerInvariant()
        if ($hostName -eq '127.0.0.1' -or $hostName -eq '::1' -or $hostName -eq '[::1]') {
            return
        }
    }
    Fail "$Label must use https:// (plain http:// is allowed only for literal 127.0.0.1 or [::1])."
}

function Test-Sha256Hex {
    param([string]$Value)
    return ($Value -match '^[0-9a-fA-F]{64}$')
}

function Get-LowerSha256 {
    param([Parameter(Mandatory = $true)][string]$LiteralPath)
    return (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Ensure-PrivateDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$UserSid
    )
    if (Test-Path -LiteralPath $Path) {
        if (Test-IsReparsePoint -LiteralPath $Path) {
            Fail "Refusing to use symlink or junction at $Path."
        }
        $existing = Get-Item -LiteralPath $Path -Force
        if (-not $existing.PSIsContainer) {
            Fail "Expected a directory at $Path, found a file."
        }
    } else {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }

    $grantArg = "*$($UserSid):(OI)(CI)F"
    $res = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($Path, '/inheritance:r', '/grant:r', $grantArg)
    if ($res.ExitCode -ne 0) {
        Fail "Failed to lock down ACLs on ${Path}: $($res.Output)"
    }
}

function Write-Utf8NoBomAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content,
        [Parameter(Mandatory = $true)][string]$UserSid
    )
    $parent = Split-Path -Path $Path -Parent
    $tempName = ".tmp-$([System.Guid]::NewGuid().ToString('N')).json"
    $tempPath = Join-Path -Path $parent -ChildPath $tempName
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        [System.IO.File]::WriteAllText($tempPath, $Content, $utf8NoBom)
        $grantArg = "*$($UserSid):F"
        $res = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($tempPath, '/inheritance:r', '/grant:r', $grantArg)
        if ($res.ExitCode -ne 0) {
            Fail "Failed to lock down ACLs on ${tempPath}: $($res.Output)"
        }
        Move-Item -LiteralPath $tempPath -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $tempPath) {
            Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Check-WindowsSandboxPrerequisites {
    $services = @('BFE', 'MpsSvc')
    foreach ($svcName in $services) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -eq $svc -or $svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            Write-Warning "Windows service '$svcName' is not running. The Windows AppContainer sandbox requires BFE and MpsSvc for network isolation; pmev-worker will refuse jobs until both are running."
        }
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning "Running from an elevated Administrator prompt. Installing and running pmev-worker as a standard (non-elevated) user is recommended."
    }
}

function Read-TrustRootObject {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Fail "TrustRootFile not found: $Path"
    }
    if (Test-IsReparsePoint -LiteralPath $Path) {
        Fail "Refusing to follow symlink for TrustRootFile: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -le 0 -or $item.Length -gt $MaxTrustRootBytes) {
        Fail "TrustRootFile size is out of range (1..$MaxTrustRootBytes bytes)."
    }
    $raw = [System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)
    $parsed = $raw | ConvertFrom-Json
    if ($null -eq $parsed) {
        Fail "TrustRootFile contains invalid JSON."
    }

    $allowedKeys = @(
        'version',
        'base_keys',
        'base_threshold',
        'extension_keys',
        'extension_threshold',
        'reserved_namespaces'
    )
    $propNames = @($parsed.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in $propNames) {
        if ($allowedKeys -notcontains $name) {
            Fail "TrustRootFile contains unknown field '$name'."
        }
    }
    foreach ($required in @('version', 'base_keys', 'base_threshold', 'extension_threshold')) {
        if ($propNames -notcontains $required) {
            Fail "TrustRootFile is missing required field '$required'."
        }
    }

    $version = [uint64]$parsed.version
    if ($version -lt 1) {
        Fail "pack_trust_root.version must be >= 1."
    }
    $baseKeys = @($parsed.base_keys)
    if ($baseKeys.Count -lt 1) {
        Fail "pack_trust_root.base_keys must contain at least one 64-hex public key."
    }
    foreach ($k in $baseKeys) {
        if (-not (Test-Sha256Hex -Value ([string]$k))) {
            Fail "pack_trust_root.base_keys contains a malformed key (expected 64 hex digits)."
        }
    }
    $extKeys = @()
    if ($propNames -contains 'extension_keys' -and $null -ne $parsed.extension_keys) {
        $extKeys = @($parsed.extension_keys)
        foreach ($k in $extKeys) {
            if (-not (Test-Sha256Hex -Value ([string]$k))) {
                Fail "pack_trust_root.extension_keys contains a malformed key (expected 64 hex digits)."
            }
        }
    }
    $reserved = @()
    if ($propNames -contains 'reserved_namespaces' -and $null -ne $parsed.reserved_namespaces) {
        $reserved = @($parsed.reserved_namespaces)
    }

    $baseThreshold = [int]$parsed.base_threshold
    if ($baseThreshold -lt 1 -or $baseThreshold -gt $baseKeys.Count) {
        Fail "pack_trust_root.base_threshold ($baseThreshold) must be in 1..$($baseKeys.Count)."
    }
    $totalKeys = $baseKeys.Count + $extKeys.Count
    $extThreshold = [int]$parsed.extension_threshold
    if ($extThreshold -lt 1 -or $extThreshold -gt $totalKeys) {
        Fail "pack_trust_root.extension_threshold ($extThreshold) must be in 1..$totalKeys."
    }

    $obj = [ordered]@{
        version             = $version
        base_keys           = $baseKeys
        base_threshold      = $baseThreshold
        extension_keys      = $extKeys
        extension_threshold = $extThreshold
        reserved_namespaces = $reserved
    }
    return $obj
}

$RunRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

function Remove-WorkerScheduledTask {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        try {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        } catch {
            # Ignore if the task is not currently running.
        }
        try {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Host "Removed scheduled task '$TaskName'."
        } catch {
            Write-Warning "Could not remove scheduled task '$TaskName' without elevation: $($_.Exception.Message)"
        }
    }
    if (Test-Path -LiteralPath $RunRegPath) {
        $prop = Get-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            Remove-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -ErrorAction SilentlyContinue
            Write-Host "Removed per-user logon entry '$TaskName' from $RunRegPath."
        }
    }
}

function Install-WorkerScheduledTask {
    param([Parameter(Mandatory = $true)][string]$InstalledBinary)
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $InstalledBinary -Argument 'start'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

    try {
        Register-ScheduledTask `
            -TaskName $TaskName `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Description 'ProofMesh edge verifier worker (current user, non-elevated)' `
            -Force | Out-Null
        Write-Host "Registered per-user scheduled task '$TaskName' (runs at logon with Limited privileges)."
    } catch {
        # On Windows 10/11, LogonTrigger scheduled tasks require elevation; fall back to HKCU Run.
        Write-Warning "Scheduled task registration requires elevation ($($_.Exception.Message)); registering per-user HKCU Run entry instead."
        if (-not (Test-Path -LiteralPath $RunRegPath)) {
            New-Item -Path $RunRegPath -Force | Out-Null
        }
        $cmdLine = "`"$InstalledBinary`" start"
        Set-ItemProperty -LiteralPath $RunRegPath -Name $TaskName -Value $cmdLine
        Write-Host "Registered per-user logon autostart '$TaskName' under $RunRegPath."
    }
}

function ConvertTo-OrderedMap {
    param([Parameter(Mandatory = $true)]$InputObject)
    $map = [ordered]@{}
    foreach ($p in $InputObject.PSObject.Properties) {
        if ($null -ne $p.Value -and $p.Value -is [System.Management.Automation.PSCustomObject]) {
            $map[$p.Name] = ConvertTo-OrderedMap -InputObject $p.Value
        } else {
            $map[$p.Name] = $p.Value
        }
    }
    return $map
}

# ------------------------------------------------------------------ main

if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA) -or -not [System.IO.Path]::IsPathRooted($env:LOCALAPPDATA)) {
    Fail "LOCALAPPDATA is not set to an absolute path."
}

$rootDir = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'pmev-worker'
$binDir = Join-Path -Path $rootDir -ChildPath 'bin'
$configDir = Join-Path -Path $rootDir -ChildPath 'config'
$stateDir = Join-Path -Path $rootDir -ChildPath 'state'
$cacheDir = Join-Path -Path $rootDir -ChildPath 'cache'
$installedBinary = Join-Path -Path $binDir -ChildPath 'pmev-worker.exe'
$configPath = Join-Path -Path $configDir -ChildPath 'config.json'

if ($Uninstall -or $Purge) {
    Remove-WorkerScheduledTask
    if (Test-Path -LiteralPath $rootDir) {
        if (Test-IsReparsePoint -LiteralPath $rootDir) {
            Fail "Refusing to modify or remove reparse point at $rootDir."
        }
    }
    if (Test-Path -LiteralPath $binDir) {
        if (Test-IsReparsePoint -LiteralPath $binDir) {
            Fail "Refusing to remove reparse point at $binDir."
        }
        Remove-Item -LiteralPath $binDir -Recurse -Force
    }
    if ($Purge) {
        foreach ($dir in @($configDir, $stateDir, $cacheDir, $rootDir)) {
            if (Test-Path -LiteralPath $dir) {
                if (Test-IsReparsePoint -LiteralPath $dir) {
                    Fail "Refusing to remove reparse point at $dir."
                }
                Remove-Item -LiteralPath $dir -Recurse -Force
            }
        }
        Write-Host "Uninstalled and purged binary, config (token), state (trust roots), and cache under $rootDir."
    } else {
        Write-Host "Uninstalled binary under $binDir. Config, state, and cache were kept; pass -Purge to delete them."
    }
    exit 0
}

# Validate required install parameters.
if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    Fail "Missing -BinaryPath (path to pmev-worker.exe)."
}
if (-not (Test-Sha256Hex -Value $ExpectedSha256)) {
    Fail "-ExpectedSha256 is required and must be exactly 64 hexadecimal characters."
}
$expectedHash = $ExpectedSha256.ToLowerInvariant()

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    Fail "BinaryPath does not exist or is not a file: $BinaryPath"
}
if (Test-IsReparsePoint -LiteralPath $BinaryPath) {
    Fail "Refusing to install from a symlink or reparse point: $BinaryPath"
}
$binaryItem = Get-Item -LiteralPath $BinaryPath -Force
if ($binaryItem.Extension.ToLowerInvariant() -ne '.exe') {
    Fail "BinaryPath must point to a .exe file."
}
if ($binaryItem.Length -le 0 -or $binaryItem.Length -gt $MaxBinaryBytes) {
    Fail "Binary size is out of bounds (1..$MaxBinaryBytes bytes)."
}

# Verify SHA-256 BEFORE staging or executing anything.
$actualHash = Get-LowerSha256 -LiteralPath $binaryItem.FullName
if ($actualHash -ne $expectedHash) {
    Fail "SHA-256 mismatch for $($binaryItem.FullName): expected $expectedHash, got $actualHash. Refusing to install."
}

$existingConfig = Test-Path -LiteralPath $configPath -PathType Leaf
$updateConfig = $false
if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
    Assert-SafeUrl -Value $ServerUrl -Label 'ServerUrl'
    $updateConfig = $true
} elseif (-not $existingConfig) {
    Fail "-ServerUrl is required on initial installation (no existing $configPath found)."
}

if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
    Assert-SafeUrl -Value $TrustRootBaseUrl -Label 'TrustRootBaseUrl'
    $updateConfig = $true
}

$resolvedLeanDir = ''
if (-not [string]::IsNullOrWhiteSpace($LeanDir)) {
    if ($Toolchain -notmatch '^leanprover/lean4:v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-rc[0-9]{1,6})?$') {
        Fail "Toolchain '$Toolchain' must match 'leanprover/lean4:vX.Y.Z[-rcN]'."
    }
    if (-not (Test-Path -LiteralPath $LeanDir -PathType Container)) {
        Fail "LeanDir does not exist or is not a directory: $LeanDir"
    }
    if (Test-IsReparsePoint -LiteralPath $LeanDir) {
        Fail "Refusing to use a symlink or junction for LeanDir: $LeanDir"
    }
    $resolvedLeanDir = (Get-Item -LiteralPath $LeanDir -Force).FullName
    $leanExe = Join-Path -Path (Join-Path -Path $resolvedLeanDir -ChildPath 'bin') -ChildPath 'lean.exe'
    if (-not (Test-Path -LiteralPath $leanExe -PathType Leaf)) {
        Fail "LeanDir does not contain bin\lean.exe: $resolvedLeanDir"
    }
    $updateConfig = $true
}

$trustRootObj = $null
if (-not [string]::IsNullOrWhiteSpace($TrustRootFile)) {
    $trustRootObj = Read-TrustRootObject -Path $TrustRootFile
    $updateConfig = $true
}

Check-WindowsSandboxPrerequisites

$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Ensure-PrivateDirectory -Path $rootDir -UserSid $userSid
Ensure-PrivateDirectory -Path $binDir -UserSid $userSid
Ensure-PrivateDirectory -Path $configDir -UserSid $userSid
Ensure-PrivateDirectory -Path $stateDir -UserSid $userSid
Ensure-PrivateDirectory -Path $cacheDir -UserSid $userSid

# Stage binary into a private temporary directory, re-verify SHA-256, run self-check, then move into bin\.
$stagingDir = Join-Path -Path $rootDir -ChildPath (".staging-" + [System.Guid]::NewGuid().ToString('N'))
try {
    Ensure-PrivateDirectory -Path $stagingDir -UserSid $userSid
    $stagedBinary = Join-Path -Path $stagingDir -ChildPath 'pmev-worker.exe'
    Copy-Item -LiteralPath $binaryItem.FullName -Destination $stagedBinary -Force
    $stagedHash = Get-LowerSha256 -LiteralPath $stagedBinary
    if ($stagedHash -ne $expectedHash) {
        Fail "Staged binary SHA-256 verification failed after copy; installation aborted."
    }

    $selfCheckRes = Invoke-Native -FilePath $stagedBinary -ArgumentList @('self-check')
    if ($selfCheckRes.ExitCode -ne 0) {
        Fail "pmev-worker.exe self-check failed (exit $($selfCheckRes.ExitCode)): $($selfCheckRes.Output)"
    }
    $selfCheckLine = $selfCheckRes.Output
    if ($selfCheckLine -notmatch '^pmev-worker [0-9A-Za-z.+-]+ self-check ok$') {
        Fail "Unexpected self-check output: $selfCheckLine"
    }

    Move-Item -LiteralPath $stagedBinary -Destination $installedBinary -Force
    $grantArg = "*$($userSid):F"
    $aclRes = Invoke-Native -FilePath 'icacls.exe' -ArgumentList @($installedBinary, '/inheritance:r', '/grant:r', $grantArg)
    if ($aclRes.ExitCode -ne 0) {
        Fail "Failed to lock down ACLs on ${installedBinary}: $($aclRes.Output)"
    }
    Write-Host "Installed $selfCheckLine -> $installedBinary"
} finally {
    if (Test-Path -LiteralPath $stagingDir) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($updateConfig) {
    if ($existingConfig) {
        if (Test-IsReparsePoint -LiteralPath $configPath) {
            Fail "Refusing to follow symlink for existing config: $configPath"
        }
        $existingRaw = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
        $existingParsed = $existingRaw | ConvertFrom-Json
        if ($null -eq $existingParsed) {
            Fail "Existing config at $configPath contains invalid JSON."
        }
        $configObj = ConvertTo-OrderedMap -InputObject $existingParsed
        if (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
            $configObj['server_url'] = $ServerUrl
        }
        if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
            if (-not $configObj.Contains('toolchains') -or $null -eq $configObj['toolchains']) {
                $configObj['toolchains'] = [ordered]@{}
            }
            $configObj['toolchains'][$Toolchain] = $resolvedLeanDir
        }
        if ($null -ne $trustRootObj) {
            $configObj['pack_trust_root'] = $trustRootObj
        }
        if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
            $configObj['trust_root_base_url'] = $TrustRootBaseUrl
        }
    } else {
        $toolchainsMap = [ordered]@{}
        if (-not [string]::IsNullOrWhiteSpace($resolvedLeanDir)) {
            $toolchainsMap[$Toolchain] = $resolvedLeanDir
        }
        $configObj = [ordered]@{
            server_url = $ServerUrl
            toolchains = $toolchainsMap
            slots      = 1
            yield      = [ordered]@{
                when_active         = $true
                idle_secs           = 120
                min_battery_percent = 40
                pause_on_battery    = $true
            }
        }
        if ($null -ne $trustRootObj) {
            $configObj['pack_trust_root'] = $trustRootObj
        }
        if (-not [string]::IsNullOrWhiteSpace($TrustRootBaseUrl)) {
            $configObj['trust_root_base_url'] = $TrustRootBaseUrl
        }
    }
    $json = $configObj | ConvertTo-Json -Depth 10
    Write-Utf8NoBomAtomic -Path $configPath -Content ($json + "`n") -UserSid $userSid
    Write-Host "Wrote worker configuration to $configPath"
} else {
    Write-Host "Kept existing configuration at $configPath"
}

if ($InstallTask) {
    Install-WorkerScheduledTask -InstalledBinary $installedBinary
}

Write-Host ''
Write-Host 'Next steps:'
Write-Host "  1. Enroll your Personal Access Token via stdin (never pass tokens on the command line):"
Write-Host "       & `"$installedBinary`" enroll"
Write-Host "     (Alternatively set the PMEV_WORKER_TOKEN environment variable for the worker process.)"
Write-Host "  2. Start the worker:"
if ($InstallTask) {
    Write-Host "       Start-ScheduledTask -TaskName '$TaskName'"
    Write-Host "     or interactively:"
}
Write-Host "       & `"$installedBinary`" start"
Write-Host ''
Write-Host 'Privacy notice (D37): Peer-to-peer (P2P) sharing stays DISABLED by default and was NOT enabled.'
Write-Host 'If you later opt into P2P in your local configuration, other members'' nodes will see this machine''s public IP.'
