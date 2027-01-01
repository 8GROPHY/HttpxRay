#!/bin/sh
# Prints the section of CHANGELOG.md for a version such as v1.0.0.
set -eu
cd "$(dirname "$0")/.."
notes=$(awk -v v="## ${1#v}" '$0 == v { on = 1; next } /^## / { on = 0 } on' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md has no section for ${1#v}" >&2; exit 1; }
printf '%s\n' "$notes"
