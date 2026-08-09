[CmdletBinding()]
param(
    [string] $ResticPath,
    [switch] $KeepTestData
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$temporaryParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$testRoot = Join-Path $temporaryParent ("resticpal-server-maintenance-{0}" -f [Guid]::NewGuid().ToString('N'))
$previousPassword = $env:RESTIC_PASSWORD
$previousServerPassword = $env:RESTICPAL_E2E_RESTIC_PASSWORD
$random = $null

try {
    New-Item -ItemType Directory -Path $testRoot | Out-Null
    if ([string]::IsNullOrWhiteSpace($ResticPath)) {
        $ResticPath = Join-Path $testRoot 'restic.exe'
        & (Join-Path $PSScriptRoot 'Get-Restic.ps1') -DestinationPath $ResticPath
    } else {
        $ResticPath = (Resolve-Path -LiteralPath $ResticPath).Path
    }

    $sourcePath = Join-Path $testRoot 'source'
    $backupRepository = Join-Path $testRoot 'repository'
    $configPath = Join-Path $testRoot 'server.toml'
    New-Item -ItemType Directory -Path $sourcePath | Out-Null
    $password = "test-$([Guid]::NewGuid().ToString('N'))"
    $env:RESTIC_PASSWORD = $password
    $env:RESTICPAL_E2E_RESTIC_PASSWORD = $password

    & $ResticPath -r $backupRepository init
    if ($LASTEXITCODE -ne 0) { throw 'Unable to initialize the disposable repository.' }

    $payloadPath = Join-Path $sourcePath 'payload.bin'
    $payload = New-Object byte[] (1024 * 1024)
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($payload)
    [IO.File]::WriteAllBytes($payloadPath, $payload)
    & $ResticPath -r $backupRepository backup $sourcePath --time ([DateTime]::UtcNow.AddYears(-2).ToString('yyyy-MM-dd HH:mm:ss'))
    if ($LASTEXITCODE -ne 0) { throw 'Unable to create the old test snapshot.' }

    $random.GetBytes($payload)
    [IO.File]::WriteAllBytes($payloadPath, $payload)
    & $ResticPath -r $backupRepository backup $sourcePath --time ([DateTime]::UtcNow.AddYears(-1).ToString('yyyy-MM-dd HH:mm:ss'))
    if ($LASTEXITCODE -ne 0) { throw 'Unable to create the retention-boundary test snapshot.' }

    $random.GetBytes($payload)
    [IO.File]::WriteAllBytes($payloadPath, $payload)
    & $ResticPath -r $backupRepository backup $sourcePath --time ([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'))
    if ($LASTEXITCODE -ne 0) { throw 'Unable to create the current test snapshot.' }

    $before = @((& $ResticPath -r $backupRepository snapshots --json | ConvertFrom-Json))
    if ($LASTEXITCODE -ne 0 -or $before.Count -ne 3) {
        throw "Expected three snapshots before maintenance; found $($before.Count)."
    }
    $preview = & $ResticPath -r $backupRepository forget --keep-within 30d --dry-run -vv
    if ($LASTEXITCODE -ne 0) { throw 'Unable to preview the retention policy.' }
    Write-Host ($preview -join [Environment]::NewLine)

    $escapedRestic = $ResticPath.Replace("'", "''")
    $escapedRepository = $backupRepository.Replace("'", "''")
    @"
listen = "127.0.0.1:0"
database_path = "state.db"
signing_key_env = "RESTICPAL_UNUSED_SIGNING_KEY"
admin_token_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[repositories]]
id = "local"
url = '$escapedRepository'
restic_path = '$escapedRestic'
keep_within = "30d"

[repositories.secret_env]
RESTIC_PASSWORD = "RESTICPAL_E2E_RESTIC_PASSWORD"
"@ | Set-Content -LiteralPath $configPath -Encoding utf8

    Push-Location $repositoryRoot
    try {
        & cargo run --quiet -- maintain $configPath local
        if ($LASTEXITCODE -ne 0) { throw 'Server-side maintenance command failed.' }
    } finally {
        Pop-Location
    }

    $after = @((& $ResticPath -r $backupRepository snapshots --json | ConvertFrom-Json))
    if ($LASTEXITCODE -ne 0 -or $after.Count -ne 2) {
        throw "Expected the current and retention-boundary snapshots after maintenance; found $($after.Count)."
    }
    if ($after.id -contains $before[0].id) {
        throw 'The expired oldest snapshot was not removed by server maintenance.'
    }
    & $ResticPath -r $backupRepository check
    if ($LASTEXITCODE -ne 0) { throw 'Repository check failed after server maintenance.' }
    Write-Host 'Local server-side forget, prune, pack cleanup, and repository check passed.'
} finally {
    if ($null -ne $random) { $random.Dispose() }
    $env:RESTIC_PASSWORD = $previousPassword
    $env:RESTICPAL_E2E_RESTIC_PASSWORD = $previousServerPassword
    if ($KeepTestData) {
        Write-Host "Kept disposable maintenance data at $testRoot"
    } elseif (Test-Path -LiteralPath $testRoot) {
        $resolvedTestRoot = [IO.Path]::GetFullPath($testRoot)
        if (-not $resolvedTestRoot.StartsWith($temporaryParent + '\', [StringComparison]::OrdinalIgnoreCase) -or
            -not ([IO.Path]::GetFileName($resolvedTestRoot)).StartsWith('resticpal-server-maintenance-', [StringComparison]::Ordinal)) {
            throw "Refusing to remove an unexpected test directory: $resolvedTestRoot"
        }
        Remove-Item -LiteralPath $resolvedTestRoot -Recurse -Force
    }
}
