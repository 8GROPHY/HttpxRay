# Builds httpxray on Windows. Add -All to build every supported platform.
param([string]$Version = "dev", [switch]$All)
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $env:CGO_ENABLED = "0"
    $ld = "-s -w -X github.com/8GROPHY/httpxray/internal/cli.Version=$Version"
    if (-not $All) {
        go build -trimpath -ldflags $ld -o bin/httpxray.exe ./cmd/httpxray
        if ($LASTEXITCODE -ne 0) { throw "build failed" }
        Write-Output "bin/httpxray.exe"
        return
    }
    $targets = "linux/amd64", "linux/arm64", "linux/386", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64", "freebsd/amd64"
    $sums = foreach ($t in $targets) {
        $env:GOOS, $env:GOARCH = $t.Split("/")
        $ext = if ($env:GOOS -eq "windows") { ".exe" } else { "" }
        $name = "httpxray_${Version}_$($env:GOOS)_$($env:GOARCH)$ext"
        go build -trimpath -ldflags $ld -o "dist/$name" ./cmd/httpxray
        if ($LASTEXITCODE -ne 0) { throw "build failed for $t" }
        Write-Host "dist/$name"
        "$((Get-FileHash "dist/$name" -Algorithm SHA256).Hash.ToLower())  $name"
    }
    # sha256sum -c rejects CRLF line endings.
    ($sums -join "`n") + "`n" | Set-Content -Encoding ascii -NoNewline dist/SHA256SUMS
} finally {
    foreach ($k in $saved.Keys) { Set-Item "env:$k" $saved[$k] }
    Pop-Location
}
