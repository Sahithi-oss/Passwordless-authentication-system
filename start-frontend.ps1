# Installs dependencies (if needed) and starts the React + Vite Frontend on http://localhost:5173

Set-Location (Join-Path $PSScriptRoot "frontend")
if (-not (Test-Path "node_modules")) {
    Write-Host "==> Installing frontend npm packages..." -ForegroundColor Yellow
    npm install
}

Write-Host "==> Starting React + Vite Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
npm run dev
