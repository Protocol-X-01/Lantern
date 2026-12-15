#!/usr/bin/env bash

mirage_verify_review_snapshot() (
  cd "$1" || exit 1
  sha256sum --quiet -c SHA256SUMS || exit 1
  cd source || exit 1
  [[ -z "$(find . ! -type d ! -type f -print -quit)" ]] || exit 1
  find . -type f -printf '%P\0' | LC_ALL=C sort -z | cmp - ../source-files.nul || exit 1
  sha256sum --quiet -c ../SOURCE-SHA256SUMS
)
