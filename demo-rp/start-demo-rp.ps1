$ErrorActionPreference = "Stop"

Set-Location -Path $PSScriptRoot

if (-not $env:JAVA_HOME -and (Test-Path "C:\Program Files\Java\jdk-24")) {
    $env:JAVA_HOME = "C:\Program Files\Java\jdk-24"
}

$mvnCmd = Get-Command mvn -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $mvnCmd) {
    $bundledMvn = "C:\Program Files\JetBrains\IntelliJ IDEA 2025.3.2\plugins\maven\lib\maven3\bin\mvn.cmd"
    if (Test-Path $bundledMvn) {
        $mvnCmd = $bundledMvn
    } else {
        Write-Error "Maven (mvn.cmd) could not be found."
        exit 1
    }
}

Write-Host "Starting Demo Relying Party on http://localhost:8081 (RP ID: localhost)..." -ForegroundColor Cyan
& $mvnCmd spring-boot:run
