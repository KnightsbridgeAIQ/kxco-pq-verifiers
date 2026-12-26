#!/usr/bin/env bash
# Print the CHANGELOG section for one release tag, for its GitHub release.
set -euo pipefail
tag=$1
lang=${tag%%/*}
ver=${tag#*/v}
case $lang in go) name=Go ;; python) name=Python ;; rust) name=Rust ;; *) exit 1 ;; esac

awk -v a="$name $ver" -v b="$tag" '
  /^## / {
    head = $0; sub(/^## \[/, "", head); sub(/\].*/, "", head)
    n = split(head, part, /, */); on = 0
    for (i = 1; i <= n; i++) if (part[i] == a || part[i] == b) on = 1
    next
  }
  on { print; found = 1 }
  END { exit !found }
' CHANGELOG.md
