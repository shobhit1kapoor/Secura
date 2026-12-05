param(
    [ValidateSet("up", "down", "export-ca", "trust-ca", "seed-demo", "backup", "restore-check", "advance-recovery-epoch", "verify-recovery-epoch", "verify-recovery-gate", "agent-demo", "framework-demos", "verify-agent-isolation", "evaluate-core", "delegation-demo", "commit-controls-demo", "effect-latency-demo", "api-smoke", "authority-topology-demo", "lock-contention-demo", "verify-admission", "verify-global-admission")]
    [string]$Action = "up",
    [int]$HttpsPort = 8443,
    [string]$BackupPath,
    [switch]$ConfirmRecovery
)

$ErrorActionPreference = "Stop"
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$runtimeRoot = Join-Path $env:LOCALAPPDATA "Secura\compose-runtime"
$secretsRoot = Join-Path $runtimeRoot "secrets"
$signingRoot = Join-Path $runtimeRoot "signing"
$verificationRoot = Join-Path $runtimeRoot "verification-keys"
$recoveryStateRoot = Join-Path $runtimeRoot "recovery-state"
$deploymentEpochPath = Join-Path $recoveryStateRoot "deployment-epoch.json"
$recoveryWorkRoot = Join-Path $runtimeRoot "recovery-work"
$caPath = Join-Path $runtimeRoot "secura-local-root.crt"
$composeFile = Join-Path $projectRoot "docker-compose.secura-stack.yml"

foreach ($directory in @($runtimeRoot, $secretsRoot, $signingRoot, $verificationRoot, $recoveryStateRoot, $recoveryWorkRoot)) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}

# Keep local credentials and signing material outside the OneDrive checkout.
& icacls.exe $runtimeRoot /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not restrict access to the local Secura runtime directory."
}

$env:SECURA_RUNTIME_DIR = $runtimeRoot.Replace("\", "/")
$env:SECURA_RECOVERY_STATE_HOST_DIR = $recoveryStateRoot.Replace("\", "/")
$env:SECURA_RECOVERY_WORK_HOST_DIR = $recoveryWorkRoot.Replace("\", "/")
$env:SECURA_HTTPS_PORT = [string]$HttpsPort
$env:SECURA_LOCAL_CA_PATH = $caPath.Replace("\", "/")
$evaluationRoot = Join-Path $runtimeRoot "evaluation-reports"
New-Item -ItemType Directory -Force -Path (Join-Path $evaluationRoot "reports") | Out-Null
& icacls.exe $evaluationRoot /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to local evaluation reports." }
& icacls.exe $recoveryWorkRoot /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to local recovery artifacts." }
& icacls.exe $recoveryStateRoot /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to local recovery state." }
$env:SECURA_EVAL_HOST_DIR = $evaluationRoot.Replace("\", "/")

function New-LocalSecret {
    $bytes = New-Object byte[] 48
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
    return [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

function Ensure-SecretFile([string]$Path, [string]$Value) {
    if (-not (Test-Path -LiteralPath $Path)) {
        [System.IO.File]::WriteAllText($Path, $Value, [System.Text.Encoding]::ASCII)
    }
}

$passwordPath = Join-Path $secretsRoot "postgres_password"
$databaseUrlPath = Join-Path $secretsRoot "database_url"
$demoAgentTokenPath = Join-Path $secretsRoot "demo_agent_token"
$existingPassword = if (Test-Path -LiteralPath $passwordPath) {
    [System.IO.File]::ReadAllText($passwordPath, [System.Text.Encoding]::ASCII).Trim()
} else {
    New-LocalSecret
}
Ensure-SecretFile $passwordPath $existingPassword
Ensure-SecretFile $databaseUrlPath "postgresql+psycopg://secura:${existingPassword}@secura-postgres:5432/secura_demo"
Ensure-SecretFile $demoAgentTokenPath "not-seeded"
& icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to the local agent credential file." }
if (-not (Test-Path -LiteralPath $caPath)) {
    [System.IO.File]::WriteAllText($caPath, "", [System.Text.Encoding]::ASCII)
}

$env:SECURA_SIGNING_KEY_PATH = Join-Path $signingRoot "secura-ed25519.key"
$env:SECURA_VERIFICATION_KEYS_DIR = $verificationRoot
if ($Action -eq "up" -and -not (Test-Path -LiteralPath $env:SECURA_SIGNING_KEY_PATH)) {
    $env:PYTHONPATH = Join-Path $projectRoot "src"
    & python -c "from secura.signing import create_signing_key; create_signing_key()"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not initialize the local Secura signing key."
    }
}

Push-Location $projectRoot
try {
    if ($Action -eq "up") {
        if (-not (Test-Path -LiteralPath $deploymentEpochPath)) {
            & docker compose -f $composeFile up --detach --wait --wait-timeout 120 secura-postgres
            if ($LASTEXITCODE -ne 0) { throw "PostgreSQL must be healthy before initializing the recovery epoch." }
            $epochTable = & docker compose -f $composeFile exec -T secura-postgres psql -U secura -d secura_demo -tAc "SELECT to_regclass('public.secura_deployment_state') IS NOT NULL"
            if ($LASTEXITCODE -ne 0) { throw "Could not inspect the deployment recovery epoch table." }
            if (($epochTable -join "").Trim() -eq "t") {
                $existingEpoch = & docker compose -f $composeFile exec -T secura-postgres psql -U secura -d secura_demo -tAc "SELECT recovery_epoch FROM secura_deployment_state WHERE id = 1"
                if ($LASTEXITCODE -ne 0 -or [int](($existingEpoch -join "").Trim()) -ne 1) {
                    throw "The external recovery epoch marker is missing for a non-initialized deployment. Refusing to recreate it."
                }
            }
            [System.IO.File]::WriteAllText(
                $deploymentEpochPath,
                '{"format":"secura.deployment_epoch.v1","epoch":1,"state":"active"}',
                [System.Text.Encoding]::ASCII
            )
            & icacls.exe $deploymentEpochPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to the deployment recovery epoch marker." }
        }
        & docker compose -f $composeFile up --build --detach --wait --wait-timeout 300
        if ($LASTEXITCODE -ne 0) {
            throw "The Secura TLS stack did not become healthy. Check: docker compose -f docker-compose.secura-stack.yml logs"
        }
        $demoTokensPath = Join-Path $runtimeRoot "demo-tokens.json"
        if (Test-Path -LiteralPath $demoTokensPath) {
            & docker compose -f $composeFile exec -T secura-api python scripts/ensure_demo_scenario.py
            if ($LASTEXITCODE -ne 0) {
                throw "The local Secura stack is healthy, but its synthetic approval scenario could not be prepared. Check: docker compose -f docker-compose.secura-stack.yml logs secura-api"
            }
        }
        $caExport = & docker compose -f $composeFile cp secura-proxy:/data/caddy/pki/authorities/local/root.crt $caPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "The local Caddy root certificate could not be exported: $caExport"
        }
        Write-Host "Secura is ready at https://localhost:$HttpsPort"
        Write-Host "Root CA: $caPath"
        Write-Host "SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $caPath).Hash)"
        Write-Host "To create synthetic demo identities and resources once: .\scripts\compose_secura.ps1 seed-demo"
        Write-Host "After reviewing the root CA, run this script with trust-ca to trust it for your Windows user."
    } elseif ($Action -eq "seed-demo") {
        $principalCount = & docker compose -f $composeFile exec -T secura-postgres psql -U secura -d secura_demo -tAc "SELECT count(*) FROM secura_principals"
        if ($LASTEXITCODE -ne 0) {
            throw "Could not inspect the local database. Start the stack before seeding the demo."
        }
        if ([int]($principalCount -join "").Trim() -ne 0) {
            throw "The local database already has principals. Demo seeding is one-time and will not alter existing data."
        }

        $demoTokens = [ordered]@{
            AGENT = New-LocalSecret
            SECOND_AGENT = New-LocalSecret
            APPROVER = New-LocalSecret
            ADMIN = New-LocalSecret
        }
        $demoTokensPath = Join-Path $runtimeRoot "demo-tokens.json"
        [System.IO.File]::WriteAllText($demoTokensPath, ($demoTokens | ConvertTo-Json), [System.Text.Encoding]::ASCII)
        & icacls.exe $demoTokensPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -LiteralPath $demoTokensPath -Force
            throw "Could not restrict access to the local demo credentials."
        }
        [System.IO.File]::WriteAllText($demoAgentTokenPath, $demoTokens.AGENT, [System.Text.Encoding]::ASCII)
        & icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Remove-Item -LiteralPath $demoTokensPath -Force
            Remove-Item -LiteralPath $demoAgentTokenPath -Force
            throw "Could not restrict access to the local agent credential."
        }

        $bootstrapCapture = Join-Path $runtimeRoot "bootstrap-capture.tmp"
        try {
            & docker compose -f $composeFile exec -T `
                -e SECURA_BOOTSTRAP_ENABLED=1 `
                -e "SECURA_DEMO_AGENT_TOKEN=$($demoTokens.AGENT)" `
                -e "SECURA_DEMO_SECOND_AGENT_TOKEN=$($demoTokens.SECOND_AGENT)" `
                -e "SECURA_DEMO_APPROVER_TOKEN=$($demoTokens.APPROVER)" `
                -e "SECURA_DEMO_ADMIN_TOKEN=$($demoTokens.ADMIN)" `
                secura-api python -m secura.bootstrap *> $bootstrapCapture
            if ($LASTEXITCODE -ne 0) {
                Remove-Item -LiteralPath $demoTokensPath -Force
                Remove-Item -LiteralPath $demoAgentTokenPath -Force
                $failure = (Get-Content -LiteralPath $bootstrapCapture -ErrorAction SilentlyContinue |
                    ForEach-Object { $_ -replace "SECURA_DEMO_[A-Z_]+=\S+", "SECURA_DEMO_TOKEN=[redacted]" } |
                    Select-Object -Last 12) -join "`n"
                throw "Synthetic demo bootstrap failed. Existing data was left unchanged. $failure"
            }
        } finally {
            if (Test-Path -LiteralPath $bootstrapCapture) {
                Remove-Item -LiteralPath $bootstrapCapture -Force
            }
        }
        Write-Host "Synthetic demo resources created. Local-only bearer tokens are stored at $demoTokensPath"
    } elseif ($Action -eq "agent-demo") {
        $demoTokensPath = Join-Path $runtimeRoot "demo-tokens.json"
        if (-not (Test-Path -LiteralPath $demoTokensPath)) {
            throw "Seed the local synthetic demo before starting the reference agent."
        }
        $demoTokens = Get-Content -LiteralPath $demoTokensPath -Raw | ConvertFrom-Json
        if (-not $demoTokens.AGENT) { throw "The local agent credential is missing from the protected token file." }
        [System.IO.File]::WriteAllText($demoAgentTokenPath, [string]$demoTokens.AGENT, [System.Text.Encoding]::ASCII)
        & icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to the local agent credential file." }
        & docker compose -f $composeFile up --detach --wait --wait-timeout 300 secura-proxy
        if ($LASTEXITCODE -ne 0) { throw "Secura must be healthy before the reference agent can start." }
        & docker compose --profile agent-demo -f $composeFile build secura-demo-agent
        if ($LASTEXITCODE -ne 0) { throw "The reference agent image could not be built." }
        & docker compose --profile agent-demo -f $composeFile run --no-deps --rm secura-demo-agent
        if ($LASTEXITCODE -ne 0) { throw "The isolated reference agent did not complete successfully." }
    } elseif ($Action -eq "verify-agent-isolation") {
        $demoTokensPath = Join-Path $runtimeRoot "demo-tokens.json"
        if (-not (Test-Path -LiteralPath $demoTokensPath)) {
            throw "Seed the local synthetic demo before verifying agent isolation."
        }
        $demoTokens = Get-Content -LiteralPath $demoTokensPath -Raw | ConvertFrom-Json
        if (-not $demoTokens.AGENT) { throw "The local agent credential is missing from the protected token file." }
        [System.IO.File]::WriteAllText($demoAgentTokenPath, [string]$demoTokens.AGENT, [System.Text.Encoding]::ASCII)
        & icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to the local agent credential file." }
        & docker compose -f $composeFile up --detach --wait --wait-timeout 300 secura-proxy
        if ($LASTEXITCODE -ne 0) { throw "Secura must be healthy before verifying agent isolation." }
        $profiles = @(
            @{ Profile = "agent-demo"; Service = "secura-demo-agent" },
            @{ Profile = "framework-agents"; Service = "secura-ag2-agent" },
            @{ Profile = "framework-agents"; Service = "secura-langgraph-agent" }
        )
        foreach ($item in $profiles) {
            & docker compose --profile $item.Profile -f $composeFile build $item.Service
            if ($LASTEXITCODE -ne 0) { throw "Could not build the isolated agent image: $($item.Service)" }
            & docker compose --profile $item.Profile -f $composeFile run --no-deps --rm --entrypoint python $item.Service -m secura_isolation_probe
            if ($LASTEXITCODE -ne 0) { throw "The isolated agent failed one or more container checks: $($item.Service)" }
        }
    } elseif ($Action -eq "framework-demos") {
        $demoTokensPath = Join-Path $runtimeRoot "demo-tokens.json"
        if (-not (Test-Path -LiteralPath $demoTokensPath)) {
            throw "Seed the local synthetic demo before starting framework agents."
        }
        $demoTokens = Get-Content -LiteralPath $demoTokensPath -Raw | ConvertFrom-Json
        if (-not $demoTokens.AGENT) { throw "The local agent credential is missing from the protected token file." }
        [System.IO.File]::WriteAllText($demoAgentTokenPath, [string]$demoTokens.AGENT, [System.Text.Encoding]::ASCII)
        & icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict access to the local agent credential file." }
        & docker compose -f $composeFile up --detach --wait --wait-timeout 300 secura-proxy
        if ($LASTEXITCODE -ne 0) { throw "Secura must be healthy before the framework agents can start." }
        foreach ($service in @("secura-ag2-agent", "secura-langgraph-agent")) {
            & docker compose --profile framework-agents -f $composeFile build $service
            if ($LASTEXITCODE -ne 0) { throw "Could not build the framework agent image: $service" }
            & docker compose --profile framework-agents -f $composeFile run --no-deps --rm $service
            if ($LASTEXITCODE -ne 0) { throw "The framework agent did not complete successfully: $service" }
        }
    } elseif ($Action -eq "verify-recovery-epoch") {
        & docker compose --profile recovery -f $composeFile build secura-recovery
        if ($LASTEXITCODE -ne 0) { throw "Could not build the isolated recovery verification image." }
        & python (Join-Path $projectRoot "scripts/run_secura_recovery_epoch_probe.py")
        if ($LASTEXITCODE -ne 0) { throw "The disposable recovery epoch verification failed." }
    } elseif ($Action -eq "verify-recovery-gate") {
        & python (Join-Path $projectRoot "scripts/probe_secura_recovery_gate.py")
        if ($LASTEXITCODE -ne 0) { throw "The HTTPS recovery fail-closed probe failed." }
    } elseif ($Action -eq "advance-recovery-epoch") {
        if (-not $ConfirmRecovery) {
            throw "Recovery rotates every principal token and revokes all grants. Re-run with -ConfirmRecovery after reviewing the local recovery procedure."
        }
        if (-not (Test-Path -LiteralPath $deploymentEpochPath)) {
            throw "The external deployment epoch is missing; refusing to reconstruct recovery trust state."
        }
        & docker compose -f $composeFile stop secura-proxy secura-api
        if ($LASTEXITCODE -ne 0) { throw "Could not stop the API and gateway before recovery." }
        & docker compose --profile recovery -f $composeFile build secura-recovery
        if ($LASTEXITCODE -ne 0) { throw "Could not build the isolated recovery operation image." }
        & docker compose --profile recovery -f $composeFile run --no-deps --rm secura-recovery
        if ($LASTEXITCODE -ne 0) { throw "Recovery did not finish. The pending marker keeps the deployment closed; inspect the recovery artifacts and rerun after resolving the error." }
        $credentialArtifacts = Get-ChildItem -LiteralPath $recoveryWorkRoot -Filter "credentials-epoch-*.json" -File |
            Where-Object { $_.Name -notlike "*.pending" } | Sort-Object LastWriteTimeUtc -Descending
        if (-not $credentialArtifacts) { throw "Recovery completed without a credential artifact." }
        $credentials = Get-Content -LiteralPath $credentialArtifacts[0].FullName -Raw | ConvertFrom-Json
        $activeAgents = @($credentials.principals | Where-Object { $_.active -and $_.role -eq "agent" } | Sort-Object name)
        $activeApprover = @($credentials.principals | Where-Object { $_.active -and $_.role -eq "approver" } | Sort-Object name | Select-Object -First 1)
        $activeAdmin = @($credentials.principals | Where-Object { $_.active -and $_.role -eq "admin" } | Sort-Object name | Select-Object -First 1)
        if (-not $activeAgents -or -not $activeApprover -or -not $activeAdmin) {
            throw "Recovery rotated credentials but did not find an active agent, approver, and admin. Keep the API stopped and use the secured recovery artifact."
        }
        $demoTokenPath = Join-Path $runtimeRoot "demo-tokens.json"
        $demoTokens = [ordered]@{
            AGENT = [string]$activeAgents[0].token
            SECOND_AGENT = if ($activeAgents.Count -gt 1) { [string]$activeAgents[1].token } else { "" }
            APPROVER = [string]$activeApprover[0].token
            ADMIN = [string]$activeAdmin[0].token
        }
        [System.IO.File]::WriteAllText($demoTokenPath, ($demoTokens | ConvertTo-Json), [System.Text.Encoding]::ASCII)
        & icacls.exe $demoTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Recovery completed, but the rotated local demo tokens could not be protected." }
        $demoAgentTokenPath = Join-Path $secretsRoot "demo_agent_token"
        [System.IO.File]::WriteAllText($demoAgentTokenPath, [string]$activeAgents[0].token, [System.Text.Encoding]::ASCII)
        & icacls.exe $demoAgentTokenPath /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Recovery completed, but the rotated agent secret could not be protected." }
        Write-Host "Recovery epoch advanced. All prior tokens and grants are invalid. API/gateway remain stopped until you review the recovery credential artifact and explicitly start Secura again."
        Write-Host "Credential artifact: $($credentialArtifacts[0].FullName)"
        Write-Host "Issue only the required new grants after reviewing restored state; the recovery operation does not restore agent authority."
    } elseif ($Action -in @("evaluate-core", "delegation-demo", "commit-controls-demo", "effect-latency-demo", "api-smoke", "authority-topology-demo", "lock-contention-demo", "verify-admission", "verify-global-admission")) {
        if (-not (Test-Path -LiteralPath $caPath) -or (Get-Item -LiteralPath $caPath).Length -eq 0) {
            throw "The local proxy CA is missing. Start Secura first with .\scripts\compose_secura.ps1 up."
        }
        & docker compose -f $composeFile up --detach --wait --wait-timeout 300 secura-proxy
        if ($LASTEXITCODE -ne 0) { throw "Secura must be healthy before the evaluation lane can run." }
        & docker compose --profile evaluation -f $composeFile build secura-evaluation
        if ($LASTEXITCODE -ne 0) { throw "The reproducible evaluation image could not be built." }
        $evaluationCommand = @("python", "scripts/evaluate_secura_core.py")
        if ($Action -eq "delegation-demo") {
            $evaluationCommand += @("--scenario", "attenuated_two_agent_mcp")
        } elseif ($Action -eq "commit-controls-demo") {
            $evaluationCommand += @("--scenario", "effect_level_commit_controls")
        } elseif ($Action -eq "effect-latency-demo") {
            $evaluationCommand += @("--scenario", "shared_authority_effect_latency")
        } elseif ($Action -eq "api-smoke") {
            $evaluationCommand += @("--scenario", "api_resource_security")
        } elseif ($Action -eq "authority-topology-demo") {
            $evaluationCommand += @("--scenario", "per_worker_grant_latency_control")
        } elseif ($Action -eq "lock-contention-demo") {
            $evaluationCommand += @("--scenario", "shared_authority_lock_wait_profile")
        } elseif ($Action -eq "verify-admission") {
            $evaluationCommand = @("python", "scripts/probe_secura_admission.py", "--requests", "600", "--concurrency", "64")
        }
        if ($Action -eq "verify-global-admission") {
            & python (Join-Path $projectRoot "scripts/probe_secura_global_admission.py") --clients 5 --connections-per-client 32
        } else {
            & docker compose --profile evaluation -f $composeFile run --no-deps --rm secura-evaluation @evaluationCommand
        }
        if ($LASTEXITCODE -ne 0) { throw "One or more deterministic evaluation scenarios failed. Inspect the JSON report under $evaluationRoot\reports." }
        if ($Action -eq "verify-admission") {
            Write-Host "Local request admission probe completed."
        } elseif ($Action -eq "verify-global-admission") {
            Write-Host "Local multi-source global admission probe completed."
        } else {
            Write-Host "Evaluation report directory: $(Join-Path $evaluationRoot 'reports')"
        }
    } elseif ($Action -eq "export-ca") {
        $caExport = & docker compose -f $composeFile cp secura-proxy:/data/caddy/pki/authorities/local/root.crt $caPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "The local Caddy root certificate could not be exported. Start the stack first. $caExport"
        }
        Write-Host "Root CA: $caPath"
        Write-Host "SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $caPath).Hash)"
    } elseif ($Action -eq "trust-ca") {
        if (-not (Test-Path -LiteralPath $caPath)) {
            $caExport = & docker compose -f $composeFile cp secura-proxy:/data/caddy/pki/authorities/local/root.crt $caPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "The local Caddy root certificate could not be exported. Start the stack first. $caExport"
            }
        }
        Write-Host "Trusting this Caddy root certificate for the current Windows user. SHA-256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $caPath).Hash)"
        & certutil.exe -user -addstore -f Root $caPath
        if ($LASTEXITCODE -ne 0) {
            throw "Windows did not import the Secura local root certificate."
        }
    } elseif ($Action -eq "backup") {
        $arguments = @("scripts/secura_backup.py", "backup")
        if ($BackupPath) { $arguments += @("--output", $BackupPath) }
        & python @arguments
        if ($LASTEXITCODE -ne 0) {
            throw "The protected local recovery bundle could not be created."
        }
    } elseif ($Action -eq "restore-check") {
        if (-not $BackupPath) {
            throw "Pass -BackupPath with a recovery bundle created by the backup action."
        }
        & python scripts/secura_backup.py restore-check --backup $BackupPath
        if ($LASTEXITCODE -ne 0) {
            throw "The recovery bundle did not pass its isolated PostgreSQL restore check."
        }
    } else {
        & docker compose -f $composeFile down
        if ($LASTEXITCODE -ne 0) {
            throw "The Secura stack did not shut down cleanly."
        }
        Write-Host "Secura containers stopped. Database, TLS CA, and signing volumes were retained."
    }
} finally {
    Pop-Location
}
