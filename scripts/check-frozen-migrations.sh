#!/usr/bin/env bash

set -euo pipefail

baseline=database/migrations/.frozen
base_revision="${1:-}"

# This package freezes migrations at the first 1.0 release candidate.
# The baseline captures the migrations shipped in the latest RC.
while read -r blob path; do
    if [[ ! -f "$path" || "$(git hash-object "$path")" != "$blob" ]]; then
        printf 'Frozen migration changed or missing: %s\n' "$path" >&2
        exit 1
    fi
done < "$baseline"

if [[ -n "$base_revision" ]]; then
    git rev-parse --verify "$base_revision^{commit}" >/dev/null

    # A branch may add baseline entries, but their existing hashes are permanent.
    if git cat-file -e "$base_revision:$baseline" 2>/dev/null; then
        while IFS= read -r entry; do
            grep -Fxq -- "$entry" "$baseline" || {
                printf 'Frozen baseline entry changed or removed: %s\n' "$entry" >&2
                exit 1
            }
        done < <(git show "$base_revision:$baseline")
    fi

    while read -r mode type blob path; do
        if [[ "$type" == blob && "$path" == *.php ]]; then
            if [[ ! -f "$path" || "$(git hash-object "$path")" != "$blob" ]]; then
                printf 'Existing migration changed or missing: %s\n' "$path" >&2
                exit 1
            fi
        fi
    done < <(git ls-tree "$base_revision" -- database/migrations/)
fi

printf 'Frozen migrations verified.\n'
