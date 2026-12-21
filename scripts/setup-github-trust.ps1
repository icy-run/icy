<#
.SYNOPSIS
    One-shot GitHub trust hardening, local SSH commit signing, and Criterion benchmark collector for icydotrun/icy.
.EXAMPLE
    .\scripts\setup-github-trust.ps1 -DryRun
.EXAMPLE
    .\scripts\setup-github-trust.ps1
.EXAMPLE
    .\scripts\setup-github-trust.ps1 -SkipBench
#>
[CmdletBinding()]
param(
    [string]$Repo = "icydotrun/icy",
    [switch]$DryRun,
    [switch]$SkipBench,
    [switch]$SkipSshSigning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Invoke-GhPut([string]$Endpoint, [string]$Label) {
    if ($DryRun) {
        Write-Host "[DRY-RUN] gh api --method PUT -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' $Endpoint" -ForegroundColor Yellow
        return
    }
    try {
        gh api --method PUT `
            -H "Accept: application/vnd.github+json" `
            -H "X-GitHub-Api-Version: 2022-11-28" `
            $Endpoint | Out-Null
        Write-Host "[OK] Enabled: $Label" -ForegroundColor Green
    } catch {
        Write-Warning "Could not enable $Label ($Endpoint): $($_.Exception.Message)"
    }
}

Write-Step "1/5 Verifying GitHub CLI authentication"
gh auth status | Out-Null
Write-Host "[OK] gh CLI authenticated" -ForegroundColor Green

Write-Step "2/5 Auditing current repository security toggles on $Repo"
$checks = @(
    @{ Name = "Private Vulnerability Reporting"; Path = "/repos/$Repo/private-vulnerability-reporting" },
    @{ Name = "Immutable Releases";              Path = "/repos/$Repo/immutable-releases" },
    @{ Name = "Dependabot Vulnerability Alerts"; Path = "/repos/$Repo/vulnerability-alerts" }
)
foreach ($c in $checks) {
    try {
        $resp = gh api -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" $c.Path 2>$null
        Write-Host "  Current [$($c.Name)]: enabled ($resp)" -ForegroundColor DarkGray
    } catch {
        Write-Host "  Current [$($c.Name)]: disabled or not yet enabled" -ForegroundColor DarkGray
    }
}

Write-Step "3/5 Enabling GitHub repository trust settings on $Repo"
Invoke-GhPut "/repos/$Repo/private-vulnerability-reporting" "Private Vulnerability Reporting"
Invoke-GhPut "/repos/$Repo/immutable-releases" "Immutable Releases"
Invoke-GhPut "/repos/$Repo/vulnerability-alerts" "Dependabot Vulnerability Alerts"
Invoke-GhPut "/repos/$Repo/automated-security-fixes" "Dependabot Security Updates"

if (-not $SkipSshSigning) {
    Write-Step "4/5 Configuring local Git SSH commit & tag signing (Verified badge)"
    $pubKey = Join-Path $HOME ".ssh\id_ed25519.pub"
    if (Test-Path $pubKey) {
        if ($DryRun) {
            Write-Host "[DRY-RUN] Would set git gpg.format=ssh, user.signingkey=$pubKey, commit.gpgsign=true, tag.gpgsign=true" -ForegroundColor Yellow
        } else {
            git config --local gpg.format ssh
            git config --local user.signingkey $pubKey
            git config --local commit.gpgsign true
            git config --local tag.gpgsign true
            Write-Host "[OK] Local repo configured to sign commits & tags with $pubKey" -ForegroundColor Green
            Write-Host "     Ensure this public key is added as a 'Signing Key' at https://github.com/settings/keys" -ForegroundColor DarkGray
        }
    } else {
        Write-Warning "No ~/.ssh/id_ed25519.pub found. Generate one with: ssh-keygen -t ed25519 -C 'your-email@icy.run'"
        Write-Host "Then upload ~/.ssh/id_ed25519.pub as a Signing Key at https://github.com/settings/keys and re-run this script." -ForegroundColor Yellow
    }
} else {
    Write-Step "4/5 Skipping SSH commit signing (-SkipSshSigning)"
}

if (-not $SkipBench) {
    Write-Step "5/5 Running Criterion benchmarks (icy-canon + icy-pdp)"
    if ($DryRun) {
        Write-Host "[DRY-RUN] Would run: cargo bench -p icy-canon -p icy-pdp" -ForegroundColor Yellow
    } elseif (-not (Test-Path "Cargo.toml")) {
        Write-Warning "Cargo.toml not found in current directory ($PWD). Run from the icydotrun/icy repo root to collect benchmarks."
    } else {
        $rawLog = & cargo bench -p icy-canon -p icy-pdp 2>&1 | Out-String
        $lines = $rawLog -split "`r?`n"
        $rows = @()
        $currentBench = $null
        foreach ($line in $lines) {
            if ($line -match '^([A-Za-z0-9_/: -]+)\s+time:\s+\[([^\]]+)\]') {
                $name = $Matches[1].Trim()
                $timing = $Matches[2].Trim()
                $rows += "| ``$name`` | ``$timing`` |"
            } elseif ($line -match '^([A-Za-z0-9_/:.-]+)\s*$') {
                $currentBench = $Matches[1].Trim()
            } elseif ($line -match '^\s+time:\s+\[([^\]]+)\]' -and $currentBench) {
                $timing = $Matches[1].Trim()
                $rows += "| ``$currentBench`` | ``$timing`` |"
                $currentBench = $null
            }
        }

        $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)
        $rustc = (& rustc --version)
        $md = @(
            "### Reproducible Criterion Results (`cargo bench -p icy-canon -p icy-pdp`)",
            "",
            "* **Host:** $cpu ($($env:OS))",
            "* **Toolchain:** ``$rustc``",
            "* **Date:** $(Get-Date -Format 'yyyy-MM-dd')",
            "",
            "| Benchmark | Criterion `time: [low median high]` |",
            "| :--- | :--- |"
        )
        if ($rows.Count -gt 0) {
            $md += $rows
        } else {
            $md += "| _(No Criterion `time:` lines matched; verify `[[bench]]` targets exist in `icy-canon` and `icy-pdp`)_ | _n/a_ |"
        }
        $outPath = Join-Path $PWD "bench-summary.md"
        [System.IO.File]::WriteAllText($outPath, ($md -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
        Write-Host "[OK] Benchmark summary written to $outPath ($($rows.Count) benchmarks captured)" -ForegroundColor Green
    }
} else {
    Write-Step "5/5 Skipping benchmarks (-SkipBench)"
}

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "Remaining 3 Browser-Only Trust Clicks (~5 minutes total):" -ForegroundColor Cyan
Write-Host "  1. Verify icy.run domain (green Org Verified badge):" -ForegroundColor White
Write-Host "     https://github.com/organizations/icydotrun/settings/domains" -ForegroundColor DarkGray
Write-Host "  2. Enable OpenSSF Scorecard workflow (with SHA pins & publish_results: true):" -ForegroundColor White
Write-Host "     https://github.com/$Repo/security/code-scanning" -ForegroundColor DarkGray
Write-Host "  3. Register OpenSSF Best Practices Passing badge (use docs/OPENSSF_BEST_PRACTICES_CHECKLIST.md):" -ForegroundColor White
Write-Host "     https://www.bestpractices.dev/en/projects/new" -ForegroundColor DarkGray
Write-Host "============================================================`n" -ForegroundColor Cyan
