#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

root=$(git rev-parse --show-toplevel)
cd -- "$root"

home_root='(/(Users|home)/|[[:alpha:]]:[/\\]+[Uu][Ss][Ee][Rr][Ss][/\\]+)'
component="[^/\\\\[:space:]<>\"',;:()\`]+"
token='sk[-]ant-|gh[p]_|AK[I]A'
key_header='[-]{5}BEGIN ([[:alnum:]-]+ )*PRIVATE KEY( BLOCK)?[-]{5}'
pattern="$home_root$component|$token|$key_header"

scan_stream() {
    # Consume all matches so that a placeholder cannot mask another hit.
    { grep -aEo -- "$pattern" || [[ $? == 1 ]]; } |
        awk -F '[/\\\\]' '$NF != "example" { hit = 1 } END { if (hit) print "match" }'
}

git ls-files -z | (
    result=0
    while IFS= read -r -d '' path; do
        if [[ -L $path ]]; then
            hit=$(readlink "./$path" | scan_stream)
        elif [[ -f $path ]]; then
            hit=$(scan_stream < "./$path")
        else
            printf 'Cannot scan tracked entry: %q\n' "$path" >&2
            result=1
            continue
        fi
        if [[ -n $hit ]]; then
            printf 'Privacy match in %q\n' "$path" >&2
            result=1
        fi
    done
    exit "$result"
)
printf 'PASS\n'
