# Connects to PostgreSQL 18 on localhost:5432, ensures fido2_auth_db exists,
# and applies database/schema.sql (creating tables and seeding initial accounts).

$PgBin = "C:\Program Files\PostgreSQL\18\bin"
$DataDir = Join-Path $PSScriptRoot "database\pgdata"
$LogFile = Join-Path $PSScriptRoot "database\postgres.log"
$SchemaFile = Join-Path $PSScriptRoot "database\schema.sql"

if (-not $env:PGPASSWORD) {
    $env:PGPASSWORD = "Siliconlabs@11"
}

Write-Host "==> Checking PostgreSQL 18 server status on localhost:5432..." -ForegroundColor Cyan
& "$PgBin\pg_isready.exe" -h localhost -p 5432
if ($LASTEXITCODE -ne 0) {
    Write-Host "==> Starting PostgreSQL 18 cluster from $DataDir..." -ForegroundColor Yellow
    & "$PgBin\pg_ctl.exe" -D $DataDir -l $LogFile start
    Start-Sleep -Seconds 2
}

Write-Host "==> Ensuring database 'fido2_auth_db' exists..." -ForegroundColor Cyan
$dbExists = & "$PgBin\psql.exe" -h localhost -p 5432 -U postgres -tc "SELECT 1 FROM pg_database WHERE datname = 'fido2_auth_db'"
if (-not ($dbExists -match "1")) {
    & "$PgBin\createdb.exe" -h localhost -p 5432 -U postgres fido2_auth_db
}

Write-Host "==> Applying database/schema.sql..." -ForegroundColor Cyan
& "$PgBin\psql.exe" -h localhost -p 5432 -U postgres -d fido2_auth_db -f $SchemaFile

Write-Host "==> PostgreSQL is ready on localhost:5432 (database: fido2_auth_db)!" -ForegroundColor Green
