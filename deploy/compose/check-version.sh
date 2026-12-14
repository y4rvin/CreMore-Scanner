#!/bin/sh
# The root Compose file merges local settings into services loaded by include.
minimum=$(cat "$(dirname "$0")/min-version") || exit 1
version=$(docker compose version --short 2>/dev/null) || exit 1
version=${version#v}
printf '%s\n' "$version" | awk -v minimum="$minimum" '
    BEGIN { split(minimum, floor, ".") }
    /^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$/ {
        prerelease = $0 ~ /^[0-9]+\.[0-9]+\.[0-9]+-/
        sub(/[-+].*$/, "")
        split($0, version, ".")
        for (i = 1; i <= 3; i++) {
            if (version[i]+0 != floor[i]+0) {
                supported = version[i]+0 > floor[i]+0
                break
            }
        }
        if (i == 4) supported = !prerelease
    }
    END { exit !(NR == 1 && supported) }
'
