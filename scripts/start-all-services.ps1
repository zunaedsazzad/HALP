<#
Starts issuer, verifier, registry, and wallet services for LOCAL DEVELOPMENT.
The verifier runs with NODE_ENV=development: VERIFIER_DOMAIN defaults to localhost and, unless
-Secret is given (>= 32 bytes), JWT_SECRET and ADMIN_API_KEY are random per process (the admin
key is printed in the verifier's log). Never use this script in production.
Usage: .\start-all-services.ps1 [-Secret <32+ byte secret>] [-IssuerPort 3001] [-VerifierPort 3002] [-RegistryPort 3003] [-WalletPort 3004]
#>
param(
	[string]$Secret = '',
	[int]$IssuerPort = 3001,
	[int]$VerifierPort = 3002,
	[int]$RegistryPort = 3003,
	[int]$WalletPort = 3004
)

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  HALP SYSTEM - STARTING ALL SERVICES" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

# Development only: every service runs with NODE_ENV=development (in-memory state unless
# HALP_DATA_DIR is set, random secrets). One registry key pair is generated so the verifier's
# bans are accepted by the registry (G-1b).
$kp = node -e "console.log(JSON.stringify(require('./wallet-sdk/dist/registry-auth.js').generateRegistryKeyPair()))" | ConvertFrom-Json
$registryVerifiers = '[{"domain":"localhost","publicKey":"' + $kp.publicKey + '"}]'
$registrySeed = $kp.seed

if ($Secret) { Write-Host "Using the JWT secret passed with -Secret" -ForegroundColor Yellow }
else { Write-Host "No -Secret: the verifier generates random development secrets" -ForegroundColor Yellow }
Write-Host ""

# Start Issuer Service
Write-Host "[1/4] Starting Issuer Service on port $IssuerPort..." -ForegroundColor Green
Start-Job -Name issuer -ScriptBlock {
	cd $using:PWD
	cd issuer-service
	$env:PORT = $using:IssuerPort
	$env:NODE_ENV = 'development'
	npm run dev
} | Out-Null

# Start Verifier Service
Write-Host "[2/4] Starting Verifier Service on port $VerifierPort..." -ForegroundColor Green
Start-Job -Name verifier -ScriptBlock {
	cd $using:PWD
	cd verifier-service
	$env:PORT = $using:VerifierPort
	# G-12: required. The exact host wallets use to reach this verifier.
	if (-not $env:VERIFIER_DOMAIN) { $env:VERIFIER_DOMAIN = 'localhost' }
	$env:NODE_ENV = 'development'
	$env:VERIFIER_REGISTRY_KEY = $using:registrySeed
	if ($using:Secret) { $env:JWT_SECRET = $using:Secret }
	npm run dev
} | Out-Null

# Start Registry Service
Write-Host "[3/4] Starting Registry Service on port $RegistryPort..." -ForegroundColor Green
Start-Job -Name registry -ScriptBlock {
	cd $using:PWD
	cd registry-service
	$env:PORT = $using:RegistryPort
	$env:NODE_ENV = 'development'
	$env:REGISTRY_VERIFIERS = $using:registryVerifiers
	npm run dev
} | Out-Null

# Start Wallet Service
Write-Host "[4/4] Starting Wallet Service on port $WalletPort..." -ForegroundColor Green
Start-Job -Name wallet -ScriptBlock {
	cd $using:PWD
	cd wallet-service
	$env:PORT = $using:WalletPort
	$env:NODE_ENV = 'development'
	npm run dev
} | Out-Null

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  ALL SERVICES STARTED!" -ForegroundColor Green
Write-Host "========================================`n" -ForegroundColor Cyan

Write-Host "Service Status:" -ForegroundColor Yellow
Write-Host "  Issuer Service:   http://localhost:$IssuerPort"
Write-Host "  Verifier Service: http://localhost:$VerifierPort"
Write-Host "  Registry Service: http://localhost:$RegistryPort"
Write-Host "  Wallet Service:   http://localhost:$WalletPort"
Write-Host "  Wallet UI:        http://localhost:$WalletPort (Open in browser)"
Write-Host ""

Write-Host "Useful Commands:" -ForegroundColor Yellow
Write-Host "  Get-Job                                          - Check job status"
Write-Host "  Receive-Job -Name issuer -Keep                   - View issuer logs"
Write-Host "  Receive-Job -Name verifier -Keep                 - View verifier logs"
Write-Host "  Receive-Job -Name registry -Keep                 - View registry logs"
Write-Host "  Receive-Job -Name wallet -Keep                   - View wallet logs"
Write-Host "  Stop-Job *; Remove-Job *                         - Stop all services"
Write-Host ""

Write-Host "Testing:" -ForegroundColor Yellow
Write-Host "  .\scripts\test-full-flow.ps1                     - Run full system test"
Write-Host ""

Write-Host "⏳ Services are initializing (wait 10-15 seconds)..." -ForegroundColor Yellow
Write-Host "Then open: http://localhost:$WalletPort`n" -ForegroundColor Green
