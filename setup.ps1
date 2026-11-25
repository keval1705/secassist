# SecAssist one-command setup: installs Node (portable, if missing), deps, then launches the app.
$ErrorActionPreference = 'Stop'
$app = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $app

function Have($c) { [bool](Get-Command $c -ErrorAction SilentlyContinue) }

Write-Host "=== SecAssist setup ===" -ForegroundColor Green

# 1. Node.js — download a portable copy if not installed (no admin needed)
if (-not (Have node)) {
  Write-Host "Node.js not found. Downloading a portable copy..." -ForegroundColor Yellow
  $ver = 'v22.11.0'
  $url = "https://nodejs.org/dist/$ver/node-$ver-win-x64.zip"
  $zip = Join-Path $env:TEMP 'secassist-node.zip'
  $dest = Join-Path $app '.node'
  Invoke-WebRequest -Uri $url -OutFile $zip
  if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
  Expand-Archive -Path $zip -DestinationPath $dest -Force
  $nodeDir = (Get-ChildItem $dest -Directory | Select-Object -First 1).FullName
  $env:Path = "$nodeDir;$env:Path"
  Write-Host "Portable Node ready." -ForegroundColor Green
}
node -v

# 2. Dependencies
if (-not (Test-Path (Join-Path $app 'node_modules'))) {
  Write-Host "Installing dependencies (one-time)..." -ForegroundColor Yellow
  npm install --no-audit --no-fund
}

# 3. Launch the app
Write-Host "Launching SecAssist..." -ForegroundColor Green
npm start
