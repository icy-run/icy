#!/usr/bin/env bash
set -euo pipefail

REPO="icydotrun/icy"
DRY_RUN=0
SKIP_BENCH=0
SKIP_SSH=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-bench) SKIP_BENCH=1; shift ;;
    --skip-ssh-signing) SKIP_SSH=1; shift ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

gh_put() {
  local endpoint="$1"
  local label="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] gh api --method PUT -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' $endpoint"
    return
  fi
  if gh api --method PUT     -H "Accept: application/vnd.github+json"     -H "X-GitHub-Api-Version: 2022-11-28"     "$endpoint" >/dev/null 2>&1; then
    echo "[OK] Enabled: $label"
  else
    echo "[WARN] Could not enable $label ($endpoint)" >&2
  fi
}

echo "==> 1/4 Verifying GitHub CLI authentication"
gh auth status >/dev/null
echo "[OK] gh CLI authenticated"

echo "==> 2/4 Enabling repository trust toggles on $REPO"
gh_put "/repos/$REPO/private-vulnerability-reporting" "Private Vulnerability Reporting"
gh_put "/repos/$REPO/immutable-releases" "Immutable Releases"
gh_put "/repos/$REPO/vulnerability-alerts" "Dependabot Vulnerability Alerts"
gh_put "/repos/$REPO/automated-security-fixes" "Dependabot Security Updates"

if [[ "$SKIP_SSH" -eq 0 ]]; then
  echo "==> 3/4 Configuring local Git SSH commit & tag signing"
  PUB_KEY="$HOME/.ssh/id_ed25519.pub"
  if [[ -f "$PUB_KEY" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[DRY-RUN] Would configure gpg.format=ssh with $PUB_KEY"
    else
      git config --local gpg.format ssh
      git config --local user.signingkey "$PUB_KEY"
      git config --local commit.gpgsign true
      git config --local tag.gpgsign true
      echo "[OK] Local repo configured to sign commits & tags with $PUB_KEY"
    fi
  else
    echo "[WARN] $PUB_KEY not found. Run: ssh-keygen -t ed25519 -C 'your-email@icy.run'"
  fi
else
  echo "==> 3/4 Skipping SSH commit signing"
fi

if [[ "$SKIP_BENCH" -eq 0 ]]; then
  echo "==> 4/4 Running Criterion benchmarks (icy-canon + icy-pdp)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Would run: cargo bench -p icy-canon -p icy-pdp"
  elif [[ ! -f "Cargo.toml" ]]; then
    echo "[WARN] Cargo.toml not found in $(pwd). Run from repo root to capture benchmarks."
  else
    {
      echo "### Reproducible Criterion Results (\`cargo bench -p icy-canon -p icy-pdp\`)"
      echo ""
      echo "* **Host:** $(uname -srm)"
      echo "* **Toolchain:** \`$(rustc --version)\`"
      echo "* **Date:** $(date -u +%Y-%m-%d)"
      echo ""
      echo "| Benchmark | Criterion \`time: [low median high]\` |"
      echo "| :--- | :--- |"
      cargo bench -p icy-canon -p icy-pdp 2>&1 | awk '
        /^[A-Za-z0-9_\/:.-]+$/ { name=$0; next }
        /time:[[:space:]]+\[/ {
          match($0, /\[[^\]]+\]/);
          t = substr($0, RSTART+1, RLENGTH-2);
          if (match($0, /^[A-Za-z0-9_\/: -]+[[:space:]]+time:/)) {
            b = $0; sub(/[[:space:]]+time:.*$/, "", b);
            printf "| `%s` | `%s` |\n", b, t;
          } else if (name != "") {
            printf "| `%s` | `%s` |\n", name, t;
            name="";
          }
        }
      '
    } > bench-summary.md
    echo "[OK] Benchmark summary written to bench-summary.md"
  fi
else
  echo "==> 4/4 Skipping benchmarks"
fi

cat <<EOF

============================================================
Remaining 3 Browser-Only Trust Clicks (~5 minutes total):
  1. Verify icy.run domain (green Org Verified badge):
     https://github.com/organizations/icydotrun/settings/domains
  2. Enable OpenSSF Scorecard workflow (with SHA pins & publish_results: true):
     https://github.com/$REPO/security/code-scanning
  3. Register OpenSSF Best Practices Passing badge (use docs/OPENSSF_BEST_PRACTICES_CHECKLIST.md):
     https://www.bestpractices.dev/en/projects/new
============================================================
EOF
