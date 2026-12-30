#!/usr/bin/env bash
# Runs `npadvisor diff` for the GitHub Action (see action.yml): writes the
# report to the job summary and to a pull request comment.
set -euo pipefail

REPO=kevinfinalboss/npadvisor
MARKER='<!-- npadvisor-report -->'
MAX_COMMENT=60000 # GitHub rejects bodies over 65536 characters

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/npadvisor.XXXXXX")

install() {
  local os arch ext=tar.gz bin=npadvisor version base file
  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    MINGW* | MSYS* | CYGWIN*) os=windows ext=zip bin=npadvisor.exe ;;
    *) echo "::error::unsupported system $(uname -s)" >&2; return 1 ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) echo "::error::unsupported architecture $(uname -m)" >&2; return 1 ;;
  esac
  version=$INPUT_VERSION
  if [ -z "$version" ] && [[ ${ACTION_REF:-} =~ ^v[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    version=$ACTION_REF
  fi
  base="https://github.com/$REPO/releases/latest/download"
  [ -n "$version" ] && base="https://github.com/$REPO/releases/download/$version"
  file="npadvisor_${os}_${arch}.$ext"

  curl -fsSL --retry 3 -o "$work/$file" "$base/$file"
  curl -fsSL --retry 3 -o "$work/checksums.txt" "$base/checksums.txt"
  # An SBOM's name ends differently, so this matches the archive only.
  (cd "$work" && awk -v f="$file" '$2 == f' checksums.txt >expected && [ -s expected ] &&
    if command -v sha256sum >/dev/null; then sha256sum -c expected; else shasum -a 256 -c expected; fi) >&2
  if [ "$ext" = zip ]; then unzip -q "$work/$file" -d "$work"; else tar -xzf "$work/$file" -C "$work"; fi
  echo "$work/$bin"
}

comment() {
  local body="$work/comment.md" id
  { echo "$MARKER"; head -c "$MAX_COMMENT" "$report"; } >"$body"
  if [ "$(wc -c <"$report")" -gt "$MAX_COMMENT" ]; then
    printf '\n\n</details>\n\nReport cut short; the full one is in the job summary.\n' >>"$body"
  fi
  id=$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" \
    --jq ".[] | select(.body | startswith(\"$MARKER\")) | select(.user.type == \"Bot\") | .id" | head -n 1) || return 1
  if [ -n "$id" ]; then
    gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -F "body=@$body" >/dev/null
  else
    gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" -F "body=@$body" >/dev/null
  fi
}

npadvisor=${INPUT_BINARY:-}
[ -n "$npadvisor" ] || npadvisor=$(install)

args=(diff -o markdown --cni "$INPUT_CNI" --min-severity "$INPUT_MIN_SEVERITY")
[ "$INPUT_FAIL_ON" = none ] || args+=(--fail-on "$INPUT_FAIL_ON")
while IFS= read -r p; do [ -z "$p" ] || args+=(-f "$p"); done <<<"$INPUT_FLOWS"
while IFS= read -r p; do [ -z "$p" ] || args+=(-p "$p"); done <<<"$INPUT_POLICIES"

report="$work/report.md"
code=0
"$npadvisor" "${args[@]}" >"$report" || code=$?
# 2 means findings at fail-on or above; anything else is a real error.
if [ "$code" -ne 0 ] && [ "$code" -ne 2 ]; then
  echo "::error::npadvisor failed (exit code $code)"
  exit "$code"
fi

cat "$report"
cat "$report" >>"$GITHUB_STEP_SUMMARY"
echo "report=$report" >>"$GITHUB_OUTPUT"

if [ "$INPUT_COMMENT" = true ] && [ -n "${PR_NUMBER:-}" ]; then
  # Pull requests from forks get a read-only token.
  comment || echo "::warning::could not comment on the pull request (does the job have pull-requests: write?); the report is in the job summary"
fi
exit "$code"
