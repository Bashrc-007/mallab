#!/usr/bin/env bash
# MalLab - GitHub publish wizard
#
# Interactive, idempotent wizard that publishes this repository to GitHub:
#   1. checks tools (git, gh) and GitHub login
#   2. asks for username, repo name, visibility, LinkedIn slug, commit identity
#   3. pre-flight safety scan (no lab config/secrets, no binaries/archives, no big files)
#   4. replaces README/docs placeholders
#   5. git init + commit, creates the GitHub repo, pushes, sets topics
#   6. enables private vulnerability reporting, creates release v0.1.0
#
# Usage:  ./scripts/publish-github.sh            (interactive)
#         ./scripts/publish-github.sh --dry-run  (show what would happen, change nothing)
set -euo pipefail

DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

# ------------------------------------------------------------------ ui helpers
if [[ -t 1 ]]; then B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; C=$'\033[36m'; N=$'\033[0m'
else B=""; G=""; Y=""; R=""; C=""; N=""; fi
step()  { printf '\n%s==> %s%s\n' "$C$B" "$*" "$N"; }
ok()    { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn()  { printf '  %s!%s %s\n' "$Y" "$N" "$*"; }
fail()  { printf '  %s✗ %s%s\n' "$R" "$*" "$N"; exit 1; }
ask()   { # ask VAR "Question" "default"
  local __var=$1 __q=$2 __def=${3:-} __ans
  if [[ -n "$__def" ]]; then read -r -p "  $__q [$__def]: " __ans; else read -r -p "  $__q: " __ans; fi
  printf -v "$__var" '%s' "${__ans:-$__def}"
}
confirm() { local a; read -r -p "  $1 [y/N]: " a; [[ "$a" =~ ^[Yy]$ ]]; }
run() { # run or print in dry-run
  if [[ $DRY_RUN -eq 1 ]]; then printf '  %s[dry-run]%s %s\n' "$Y" "$N" "$*"; else "$@"; fi
}

# Refuse to run anywhere but a MalLab repository checkout (e.g. a stray copy in ~/Downloads would make $HOME the "repo")
for marker in README.md host/LabVM.psm1 agent/hooks/guard.py guest/lab/Invoke-DynamicRun.ps1 scripts/publish-github.sh; do
  if [[ ! -f "$REPO_DIR/$marker" ]]; then
    printf '%sThis script must live in <mallab repo>/scripts/. %s is not a MalLab repository (missing %s).%s\n' \
      "$R" "$REPO_DIR" "$marker" "$N"
    printf 'Unzip mallab-github-repo.zip and run ./scripts/publish-github.sh from inside the mallab folder.\n'
    exit 1
  fi
done
if [[ "$REPO_DIR" == "$HOME" || "$REPO_DIR" == "/" || "$REPO_DIR" == "/root" ]]; then
  printf '%sRefusing to publish %s.%s\n' "$R" "$REPO_DIR" "$N"; exit 1
fi

cat <<EOF
${B}MalLab · GitHub publish wizard${N}
Repository folder: $REPO_DIR
$( [[ $DRY_RUN -eq 1 ]] && echo "${Y}DRY RUN - nothing will be changed or uploaded.${N}" )
EOF

# ------------------------------------------------------------------ 1. tools + login
step "1/6  Tools and GitHub login"
for t in git gh; do
  command -v "$t" >/dev/null || fail "$t not found. Install: sudo apt install -y git gh"
done
ok "git $(git --version | awk '{print $3}'), gh $(gh --version | head -n1 | awk '{print $3}')"
if ! gh auth status >/dev/null 2>&1; then
  warn "Not logged in to GitHub."
  if [[ $DRY_RUN -eq 1 ]]; then fail "Log in first (gh auth login), then re-run the dry run."; fi
  gh auth login --hostname github.com --git-protocol https --web
fi
GH_LOGIN=$(gh api user --jq .login)
GH_NOREPLY=$(gh api user --jq '"\(.id)+\(.login)@users.noreply.github.com"')
ok "Logged in as $GH_LOGIN"

# ------------------------------------------------------------------ 2. questions
step "2/6  Details"
ask GH_USER   "GitHub owner (user or org)" "$GH_LOGIN"
ask REPO_NAME "Repository name" "mallab"
ask VIS       "Visibility (public/private)" "public"
[[ "$VIS" == "public" || "$VIS" == "private" ]] || fail "Visibility must be public or private"
ask DESC      "Description" "Agentic malware analysis lab: Claude Code + MCP (Ghidra, x64dbg) + FLARE-VM, evidence-backed reports, validated detections"
ask LINKEDIN  "LinkedIn profile slug (linkedin.com/in/<slug>, empty = remove link)" ""
ask GIT_NAME  "Commit author name" "$(git config --global user.name 2>/dev/null || echo "$GH_LOGIN")"
ask GIT_EMAIL "Commit author email (noreply keeps your address private)" "$GH_NOREPLY"
TOPICS="malware-analysis,reverse-engineering,dfir,threat-hunting,flare-vm,ghidra,x64dbg,mcp,claude-code,yara,sigma,mitre-attack"
ask TOPICS    "Topics (comma-separated)" "$TOPICS"
FULL="$GH_USER/$REPO_NAME"

# ------------------------------------------------------------------ 3. safety scan
step "3/6  Pre-flight safety scan"
problems=0
# a) lab runtime files that must never be published
for f in config/lab.json BOOTSTRAP_STATE.md; do
  if [[ -e "$f" ]]; then warn "$f exists (git-ignored, but this looks like a working lab folder)"; problems=$((problems+1)); fi
done
if find cases inbox -mindepth 1 -not -name .gitkeep 2>/dev/null | grep -q .; then
  warn "cases/ or inbox/ contain data (git-ignored, but this looks like a working lab folder)"; problems=$((problems+1))
fi
# a2) anything unreadable (root-owned leftovers) cannot be scanned, so it is a problem by definition
unreadable=$(find . -path ./.git -prune -o ! -readable -print 2>/dev/null)
if [[ -n "$unreadable" ]]; then warn "Unreadable paths (cannot be scanned - remove or chown them):"; sed 's/^/      /' <<< "$unreadable"; problems=$((problems+1)); fi
# a3) folders that look like analysis work, not source code
odd=$(find . -path ./.git -prune -o \( -iname '*.rep' -o -iname '*.gpr' -o -iname '*malware*' -o -iname '*sample*' \) -print 2>/dev/null \
      | grep -v -e '^./tools/' -e '^./tests/' || true)
if [[ -n "$odd" ]]; then warn "Paths that look like samples or analysis projects:"; sed 's/^/      /' <<< "$odd"; problems=$((problems+1)); fi
# b) binaries, archives, captures, VM files anywhere
bad_files=$(find . -path ./.git -prune -o -type f \( -iname '*.exe' -o -iname '*.dll' -o -iname '*.sys' -o -iname '*.zip' \
  -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.pcap*' -o -iname '*.dmp' -o -iname '*.vmdk' -o -iname '*.vmx' \
  -o -iname '*.vmem' -o -iname '*.nvram' -o -iname '*.bin' \) -print 2>/dev/null)
if [[ -n "$bad_files" ]]; then warn "Binary/archive/VM files present:"; sed 's/^/      /' <<< "$bad_files"; problems=$((problems+1)); fi
# c) big files
big=$(find . -path ./.git -prune -o -type f -size +5M -print 2>/dev/null)
if [[ -n "$big" ]]; then warn "Files over 5 MB:"; sed 's/^/      /' <<< "$big"; problems=$((problems+1)); fi
# d) secret-looking content (VMware key safe, private keys, API keys, real passwords in configs)
if grep -rInE --exclude-dir=.git --exclude=publish-github.sh \
     'encryption\.keySafe|BEGIN (RSA|OPENSSH|EC|PGP) PRIVATE KEY|sk-ant-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}' . ; then
  warn "Secret-looking strings found (see lines above)"; problems=$((problems+1))
fi
if grep -hE '"Password"\s*:' config/*.example.json | grep -vq 'CHANGE_ME'; then
  warn "An example config contains a password other than CHANGE_ME"; problems=$((problems+1))
fi
if [[ $problems -eq 0 ]]; then ok "Clean: no lab data, binaries, big files or secret-looking strings"
else
  warn "$problems issue(s) found. Publishing from a fresh unzip of the repo (not your working ~/MalLab) is recommended."
  confirm "Continue anyway?" || fail "Aborted by user."
fi

# ------------------------------------------------------------------ 4. placeholders
step "4/6  Personalise README and docs"
mapfile -t ph_files < <(grep -rl --exclude-dir=.git --exclude=publish-github.sh -e YOUR_GITHUB_USERNAME -e YOUR_LINKEDIN . || true)
if [[ ${#ph_files[@]} -eq 0 ]]; then ok "No placeholders left"
else
  for f in "${ph_files[@]}"; do
    run sed -i "s#YOUR_GITHUB_USERNAME/mallab#$FULL#g; s#YOUR_GITHUB_USERNAME#$GH_USER#g" "$f"
  done
  if [[ -n "$LINKEDIN" ]]; then
    run sed -i "s#YOUR_LINKEDIN#$LINKEDIN#g" README.md
  else
    run sed -i 's#\[LinkedIn\](https://www.linkedin.com/in/YOUR_LINKEDIN) · ##' README.md
  fi
  ok "Updated: ${ph_files[*]}"
fi

# ------------------------------------------------------------------ 5. git + GitHub repo
step "5/6  Commit and create $FULL ($VIS)"
if [[ ! -d .git ]]; then run git init -q -b main; ok "git repository initialised (main)"; else ok "existing git repository"; fi
run git config user.name "$GIT_NAME"
run git config user.email "$GIT_EMAIL"
run git add -A
if [[ $DRY_RUN -eq 1 ]] || ! git diff --cached --quiet 2>/dev/null; then
  run git commit -q -m "feat: MalLab v0.1.0 - agentic malware analysis lab"
  ok "Committed"
else
  ok "Nothing new to commit"
fi

if gh repo view "$FULL" >/dev/null 2>&1; then
  warn "$FULL already exists on GitHub."
  confirm "Push to the existing repository?" || fail "Aborted by user."
  if ! git remote get-url origin >/dev/null 2>&1; then run git remote add origin "https://github.com/$FULL.git"; fi
  run git push -u origin main
else
  echo "  About to create ${B}$FULL${N} ($VIS) and push."
  confirm "Proceed?" || fail "Aborted by user."
  if git remote get-url origin >/dev/null 2>&1; then run git remote remove origin; fi
  run gh repo create "$FULL" "--$VIS" --source . --remote origin --push --description "$DESC"
fi
IFS=',' read -r -a topic_arr <<< "$TOPICS"
topic_args=()
for t in "${topic_arr[@]}"; do t=$(echo "$t" | xargs); [[ -n "$t" ]] && topic_args+=(--add-topic "$t"); done
[[ ${#topic_args[@]} -gt 0 ]] && run gh repo edit "$FULL" "${topic_args[@]}"
ok "Pushed, topics set"

# ------------------------------------------------------------------ 6. security + release
step "6/6  Security settings and release"
if [[ "$VIS" == "public" ]]; then
  if run gh api -X PUT "repos/$FULL/private-vulnerability-reporting" >/dev/null 2>&1; then ok "Private vulnerability reporting enabled"
  else warn "Could not enable private vulnerability reporting via API - do it in Settings → Code security"; fi
fi
if gh release view v0.1.0 -R "$FULL" >/dev/null 2>&1; then ok "Release v0.1.0 already exists"
elif confirm "Create release v0.1.0?"; then
  run gh release create v0.1.0 -R "$FULL" --title "v0.1.0" --notes "First public release. See CHANGELOG.md for details."
  ok "Release v0.1.0 created"
fi

cat <<EOF

${G}${B}Done.${N}  https://github.com/$FULL
Next:
  - Actions tab: all CI jobs should go green within a few minutes  (gh run watch -R $FULL)
  - Pin the repository on your GitHub profile
  - Optional: Settings → General → Social preview (upload a 1280×640 image)
EOF
