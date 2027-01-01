[CmdletBinding()]
param(
    [string]$Version = 'latest',
    [switch]$RequireAttestation
)

$ErrorActionPreference = 'Stop'
$releases = 'https://github.com/conlabx1/chain-home-command/releases'
if ($Version -ceq 'latest') {
    $release = Invoke-RestMethod -TimeoutSec 120 -Uri 'https://api.github.com/repos/conlabx1/chain-home-command/releases/latest'
    $tag = [string]$release.tag_name
    if ($tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?\z') {
        throw 'Invalid latest release tag.'
    }
} elseif ($Version -cmatch '^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))\z') {
    $tag = "v$($Matches[1])"
} else {
    throw 'Expected version X.Y.Z or latest.'
}

$download = "$releases/download/$tag"

$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
if ($architecture -ne 'AMD64' -or -not $env:LOCALAPPDATA) {
    throw 'This installer requires x64 Windows.'
}

function Add-BinToPath([string]$Bin, [EnvironmentVariableTarget]$Scope) {
    $pathValue = [Environment]::GetEnvironmentVariable('Path', $Scope)
    foreach ($entry in ($pathValue -split ';')) {
        if ($entry -and [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"')).TrimEnd('\') -ieq $Bin) {
            return
        }
    }
    $newPath = if ($pathValue) { $pathValue.TrimEnd(';') + ';' + $Bin } else { $Bin }
    [Environment]::SetEnvironmentVariable('Path', $newPath, $Scope)
}

$bin = Join-Path $env:LOCALAPPDATA 'ChainHome\bin'
$asset = 'chain-home-x86_64-pc-windows-msvc.zip'
$temp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$pending = Join-Path $bin ('.chain-home-' + [Guid]::NewGuid().ToString('N') + '.tmp')
[void][IO.Directory]::CreateDirectory($temp)
try {
    $zip = Join-Path $temp $asset
    $manifest = Join-Path $temp 'SHA256SUMS.txt'
    Invoke-WebRequest -TimeoutSec 120 -UseBasicParsing -Uri "$download/$asset" -OutFile $zip
    Invoke-WebRequest -TimeoutSec 120 -UseBasicParsing -Uri "$download/SHA256SUMS.txt" -OutFile $manifest

    $ghCmd = Get-Command gh -ErrorAction SilentlyContinue
    $ghSupportsAttestation = $false
    $ghAuthenticated = $false
    if ($ghCmd) {
        $prevErrorAction = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $ghCmd.Source attestation verify --help *>$null
            $ghSupportsAttestation = ($LASTEXITCODE -eq 0)
            if ($ghSupportsAttestation) {
                & $ghCmd.Source auth token --hostname github.com *>$null
                $ghAuthenticated = ($LASTEXITCODE -eq 0)
            }
        } finally {
            $ErrorActionPreference = $prevErrorAction
        }
    }
    if ($ghSupportsAttestation) {
        if (-not $RequireAttestation -and -not $ghAuthenticated) {
            [Console]::Error.WriteLine('chain-home: warning: gh CLI is not authenticated; skipping attestation verify and proceeding with SHA-256 verification only')
        } else {
            $verifyArgs = @(
                '--repo', 'conlabx1/chain-home-command',
                '--signer-workflow', 'conlabx1/chain-home-command/.github/workflows/release.yml',
                '--deny-self-hosted-runners',
                '--source-ref', "refs/tags/$tag"
            )
            foreach ($targetFile in @($zip, $manifest)) {
                $targetName = Split-Path -Leaf $targetFile
                $prevErrorAction = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $attOutput = (& $ghCmd.Source attestation verify $targetFile @verifyArgs 2>&1 | Out-String)
                    $attExit = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevErrorAction
                }
                if ($attExit -ne 0) {
                    if ($attOutput) {
                        [Console]::Error.WriteLine($attOutput.TrimEnd())
                    }
                    throw "Attestation verification failed for $targetName."
                }
            }
        }
    } elseif ($RequireAttestation) {
        throw 'gh CLI with attestation support is required for -RequireAttestation.'
    } else {
        [Console]::Error.WriteLine('chain-home: warning: gh attestation verify unavailable; proceeding with SHA-256 verification only')
    }
    $pattern = '^([A-Fa-f0-9]{64})\s+\*?' + [regex]::Escape($asset) + '$'
    $entries = @(Select-String -LiteralPath $manifest -Pattern $pattern -CaseSensitive)
    if ($entries.Count -ne 1) { throw "Expected one SHA-256 entry for $asset." }
    $expected = $entries[0].Matches[0].Groups[1].Value
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($zip)
        try {
            $actual = [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '')
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha256.Dispose()
    }
    if ($actual -ine $expected) {
        throw "SHA-256 mismatch for $asset."
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $executables = @($archive.Entries | Where-Object { $_.FullName -ceq 'chain-home.exe' })
        if ($executables.Count -ne 1 -or $executables[0].Length -eq 0) {
            throw 'Expected one nonempty chain-home.exe at the root of the zip.'
        }
        [void][IO.Directory]::CreateDirectory($bin)
        [IO.Compression.ZipFileExtensions]::ExtractToFile($executables[0], $pending)
    } finally {
        $archive.Dispose()
    }
    $destination = Join-Path $bin 'chain-home.exe'
    if ([IO.File]::Exists($destination)) {
        [IO.File]::Replace($pending, $destination, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [IO.File]::Move($pending, $destination)
    }
    Add-BinToPath $bin User
    Add-BinToPath $bin Process
    Write-Output "Installed $destination"
} finally {
    if ([IO.File]::Exists($pending)) { [IO.File]::Delete($pending) }
    [IO.Directory]::Delete($temp, $true)
}
