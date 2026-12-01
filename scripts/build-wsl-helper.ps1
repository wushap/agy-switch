param(
    [string]$Distro = "",
    [switch]$PreferMusl = $true
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$AssetsDir = Join-Path $RepoRoot "assets"
New-Item -ItemType Directory -Force -Path $AssetsDir | Out-Null

$wslArgs = @()
if ($Distro -ne "") {
    $wslArgs += @("-d", $Distro)
}

# Convert Windows path to WSL path
$wslRepo = (& wsl.exe @wslArgs -- wslpath -a ($RepoRoot -replace '\\', '/')).Trim()
$arch = (& wsl.exe @wslArgs -- uname -m).Trim()
if ($arch -eq "amd64") { $arch = "x86_64" }
if ($arch -eq "arm64") { $arch = "aarch64" }

Write-Host "Building agy-switch-helper inside WSL ($arch) from $wslRepo ..."

$useMusl = $false
if ($PreferMusl) {
    $muslTarget = "$arch-unknown-linux-musl"
    $targets = & wsl.exe @wslArgs -- bash -lc "rustup target list --installed 2>/dev/null || true"
    if ($targets -match [regex]::Escape($muslTarget)) {
        $useMusl = $true
    } else {
        Write-Host "musl target ($muslTarget) not installed in WSL; attempting rustup target add..."
        & wsl.exe @wslArgs -- bash -lc "rustup target add $muslTarget 2>/dev/null || true"
        $targetsAfter = & wsl.exe @wslArgs -- bash -lc "rustup target list --installed 2>/dev/null || true"
        if ($targetsAfter -match [regex]::Escape($muslTarget)) {
            $useMusl = $true
        }
    }
}

$targetDir = "/tmp/agy-switch-helper-build"
if ($useMusl) {
    $triple = "$arch-unknown-linux-musl"
    Write-Host "Compiling static musl helper for $triple..."
    & wsl.exe @wslArgs -- bash -lc "cd '$wslRepo/crates/agy-switch-helper' && CARGO_TARGET_DIR='$targetDir' cargo build --release --target '$triple'"
    $builtBin = "$targetDir/$triple/release/agy-switch-helper"
} else {
    Write-Host "Compiling native glibc helper for $arch..."
    & wsl.exe @wslArgs -- bash -lc "cd '$wslRepo/crates/agy-switch-helper' && CARGO_TARGET_DIR='$targetDir' cargo build --release"
    $builtBin = "$targetDir/release/agy-switch-helper"
}

$outFile = Join-Path $AssetsDir "agy-switch-helper-linux-$arch"
$wslOut = (& wsl.exe @wslArgs -- wslpath -a ($outFile -replace '\\', '/')).Trim()
& wsl.exe @wslArgs -- bash -lc "cp -f '$builtBin' '$wslOut' && chmod 0755 '$wslOut' && ls -lh '$wslOut'"

Write-Host "Successfully built WSL helper -> $outFile"
