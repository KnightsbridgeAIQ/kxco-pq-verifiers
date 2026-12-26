#!/usr/bin/env bash
# Fetch the published package for one release tag and check it against the tag.
#
#   fetch-release.sh <go|python|rust>/v<version> <output directory>
#
# The files come from the registry users install from (Go module proxy, PyPI,
# crates.io). Each must match the hash that registry records, and every source
# file inside it must match this repository at the tag. Any difference is an
# error, so a GitHub release never carries a file that is not that source.
set -euo pipefail

tag=$1
out=$2
lang=${tag%%/*}
ver=${tag#*/v}
[[ $tag =~ ^(go|python|rust)/v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a release tag: $tag" >&2; exit 1; }

mkdir -p "$out"
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
ua='kxco-pq-verifiers-release (+https://github.com/KnightsbridgeAIQ/kxco-pq-verifiers)'

fetch() { curl -fsSL --retry 6 --retry-delay 10 --retry-all-errors -A "$ua" -o "$2" "$1"; }

check_hash() { # file, expected sha256
  [[ $2 =~ ^[0-9a-f]{64}$ ]] || { echo "$tag: the registry gave no sha256 for $1" >&2; exit 1; }
  echo "$2  $1" | sha256sum --check --quiet
}

same() { # published file, path in the repository at the tag
  git show "$tag:$2" > "$tmp/expected"
  cmp "$1" "$tmp/expected" || { echo "$tag: published $2 differs from the tag" >&2; exit 1; }
}

case $lang in
  go)
    # go mod download checks the module against the Go checksum database.
    (cd "$tmp" && GOFLAGS=-modcacherw GOMODCACHE="$tmp/mod" GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org \
      go mod download -json "go.kxco.ai/verifiers@v$ver" > "$tmp/go.json")
    file=$out/kxco-verifiers-go-v$ver.zip
    cp "$(jq -er .Zip "$tmp/go.json")" "$file"
    unzip -q "$file" -d "$tmp/x"
    root=$tmp/x/go.kxco.ai/verifiers@v$ver
    count=0
    while IFS= read -r f; do
      # Go adds the repository's LICENSE to a module kept in a subdirectory.
      if [[ $f == LICENSE ]] && ! git cat-file -e "$tag:go/LICENSE" 2>/dev/null; then
        same "$root/$f" LICENSE
      else
        same "$root/$f" "go/$f"
      fi
      count=$((count + 1))
    done < <(cd "$root" && find . -type f -printf '%P\n')
    ;;
  python)
    fetch "https://pypi.org/pypi/kxco-verify/$ver/json" "$tmp/pypi.json"
    while IFS=$'\t' read -r name url sha; do
      [[ $name =~ ^kxco_verify-[0-9A-Za-z._-]+$ ]] || { echo "unexpected file name: $name" >&2; exit 1; }
      fetch "$url" "$out/$name"
      check_hash "$out/$name" "$sha"
    done < <(jq -er '.urls[] | [.filename, .url, .digests.sha256] | @tsv' "$tmp/pypi.json")
    mkdir "$tmp/s" "$tmp/w"
    tar -xzf "$out/kxco_verify-$ver.tar.gz" -C "$tmp/s"
    unzip -q "$out/kxco_verify-$ver-py3-none-any.whl" -d "$tmp/w"
    same "$tmp/w/kxco_verify.py" python/kxco_verify.py
    # The rest of the wheel must be its own metadata, not extra code.
    if find "$tmp/w" -type f ! -path "$tmp/w/kxco_verify.py" ! -path "$tmp/w/kxco_verify-$ver.dist-info/*" | grep .; then
      echo "$tag: unexpected files in the wheel" >&2; exit 1
    fi
    root=$tmp/s/kxco_verify-$ver
    count=1
    while IFS= read -r f; do
      case $f in PKG-INFO | setup.cfg | kxco_verify.egg-info/*) continue ;; esac # written by the build
      same "$root/$f" "python/$f"
      count=$((count + 1))
    done < <(cd "$root" && find . -type f -printf '%P\n')
    ;;
  rust)
    fetch "https://crates.io/api/v1/crates/kxco-verify/$ver" "$tmp/crate.json"
    file=$out/kxco-verify-$ver.crate
    fetch "https://static.crates.io/crates/kxco-verify/kxco-verify-$ver.crate" "$file"
    check_hash "$file" "$(jq -er .version.checksum "$tmp/crate.json")"
    tar -xzf "$file" -C "$tmp"
    root=$tmp/kxco-verify-$ver
    count=0
    while IFS= read -r f; do
      case $f in
        Cargo.toml | Cargo.lock | .cargo_vcs_info.json) continue ;; # written by cargo
        Cargo.toml.orig) same "$root/$f" rust/Cargo.toml ;;
        *) same "$root/$f" "rust/$f" ;;
      esac
      count=$((count + 1))
    done < <(cd "$root" && find . -type f -printf '%P\n')
    ;;
esac

[[ $count -gt 1 ]] || { echo "$tag: nothing was compared" >&2; exit 1; }
echo "$tag: $count source files match the tag"
