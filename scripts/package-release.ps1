param(
    [string]$OutputDir = "dist",
    [switch]$SkipNativeBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $SkipNativeBuild) {
        cargo build --release --manifest-path native\Cargo.toml
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed"
        }
        Copy-Item -LiteralPath native\target\release\launcher.exe -Destination launcher.exe -Force
        Copy-Item -LiteralPath native\target\release\payload.dll -Destination payload.dll -Force
    }

    $files = @(
        "Pawcord Auto.bat",
        "pawcord-auto.py",
        "launcher.exe",
        "payload.dll",
        "README.md",
        "LICENSE",
        "requirements.txt"
    )
    foreach ($file in $files) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "Missing required file: $file"
        }
    }

    New-Item -ItemType Directory -Force $OutputDir | Out-Null
    $zip = Join-Path $OutputDir "Pawcord.zip"
    if (Test-Path -LiteralPath $zip) {
        Remove-Item -LiteralPath $zip -Force
    }
    Compress-Archive -LiteralPath $files -DestinationPath $zip -Force

    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  Pawcord.zip" | Set-Content -Encoding ascii (Join-Path $OutputDir "SHA256SUMS.txt")

    Write-Host "Built $zip"
    Write-Host "SHA256: $hash"
} finally {
    Pop-Location
}
