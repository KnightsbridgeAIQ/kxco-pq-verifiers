#!/usr/bin/env bash
# Create or complete the signed GitHub release for each tag given.
#
#   publish-release.sh <tag>...
#
# Each published package is fetched and checked by fetch-release.sh, signed with
# Sigstore under this workflow's own identity, verified, and only then attached.
# A release that already has its signatures is left alone.
set -euo pipefail

here=$(dirname "$0")
repo=${GITHUB_REPOSITORY:?}
identity="^https://github\\.com/$repo/\\.github/workflows/github-release\\.yml@refs/(heads/main|tags/go/v[0-9.]+)\$"
newest=$(git for-each-ref --sort=-creatordate --count=1 --format='%(refname:strip=2)' refs/tags/go refs/tags/python refs/tags/rust)

for tag in "$@"; do
  git rev-parse -q --verify "refs/tags/$tag" > /dev/null || { echo "no such tag: $tag" >&2; exit 1; }

  # A release that does not exist yet is normal; any other API failure is not.
  exists=false
  assets=''
  if reply=$(gh api "repos/$repo/releases/tags/$tag" 2>&1); then
    exists=true
    assets=$(jq -r '.assets[].name' <<< "$reply")
  elif ! grep -q 'HTTP 404' <<< "$reply"; then
    echo "$reply" >&2
    exit 1
  fi

  dir=$(mktemp -d)
  bash "$here/fetch-release.sh" "$tag" "$dir"

  missing=false
  for f in "$dir"/*; do
    for want in "$(basename "$f")" "$(basename "$f").sigstore.json"; do
      grep -qxF -- "$want" <<< "$assets" || missing=true
    done
  done
  if [[ $missing == false ]]; then
    echo "$tag: already complete"
    continue
  fi

  packages=("$dir"/*)
  for f in "${packages[@]}"; do
    cosign sign-blob --yes --bundle "$f.sigstore.json" "$f" > /dev/null
    cosign verify-blob --bundle "$f.sigstore.json" \
      --certificate-identity-regexp "$identity" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com "$f"
  done

  if [[ $exists == true ]]; then
    gh release upload "$tag" "$dir"/* --repo "$repo" --clobber
  else
    notes=$(mktemp)
    bash "$here/release-notes.sh" "$tag" > "$notes"
    latest=false
    if [[ $tag == "$newest" ]]; then latest=true; fi
    gh release create "$tag" "$dir"/* --repo "$repo" --verify-tag \
      --title "$tag" --notes-file "$notes" --latest="$latest"
  fi
  echo "$tag: released with $((${#packages[@]})) signed file(s)"
done
