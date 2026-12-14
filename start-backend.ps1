# Starts the Java Spring Boot 3 FIDO2 / WebAuthn Backend on port 8080

$MvnCmd = "$env:USERPROFILE\.m2\wrapper\dists\apache-maven-3.9.12-bin\5nmfsn99br87k5d4ajlekdq10k\apache-maven-3.9.12\bin\mvn.cmd"
if (-not (Test-Path $MvnCmd)) {
    $MvnCmd = "mvn"
}

Set-Location (Join-Path $PSScriptRoot "backend")
Write-Host "==> Starting Spring Boot FIDO2 Backend on http://localhost:8080 ..." -ForegroundColor Cyan
& $MvnCmd spring-boot:run
