#!/bin/zsh
# Local posture audit: writes sait check/self-test output to ./reports (git-ignored).
# Safe to run from launchd or by hand; resolves the repo from this script's location.
export PATH="$HOME/.local/bin:$HOME/.local/go/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/opt/local/bin:/opt/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
cd "${0:A:h}" || exit 1
mkdir -p reports

# Only fast-forward on a clean tree; never fail the audit because the pull failed.
if git diff --quiet && git diff --cached --quiet; then
  if git rev-parse --abbrev-ref --symbolic-full-name @{u} >/dev/null 2>&1 && git diff --quiet && git diff --cached --quiet; then
    git pull --ff-only >/dev/null 2>&1 || echo "warn: git pull skipped" >&2
  fi
fi

{ echo "commit: $(git rev-parse --short HEAD)"; } > reports/last-commit.txt
sait check --json > reports/latest-posture.json 2>&1
sait self-test > reports/latest-selftest.txt 2>&1
date -u +"%Y-%m-%dT%H:%M:%SZ" > reports/last-run.txt
