#!/bin/bash
# Read package metadata for the exact executable selected for version inspection.

web_command_package() {
    local executable="$1" record owner
    local package='[[:alnum:]][[:alnum:].+_~-]*(:[[:alnum:]-]+)?'
    local version='[[:digit:]][[:alnum:].+_~:-]*'
    if command -v rpm >/dev/null 2>&1 &&
        record="$(LC_ALL=C rpm -qf --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' -- "$executable" 2>/dev/null)" &&
        [[ "$record" =~ ^$package[[:blank:]]$version$ ]]; then
        printf '%s\n' "$record"
        return 0
    fi
    if command -v dpkg-query >/dev/null 2>&1 &&
        record="$(LC_ALL=C dpkg-query -S -- "$executable" 2>/dev/null)"; then
        owner="${record%%: *}"
        if [[ "$owner" =~ ^$package$ && "$record" == "$owner: $executable" ]] &&
            record="$(LC_ALL=C dpkg-query -W -f='${binary:Package} ${Version} ${db:Status-Status}\n' -- "$owner" 2>/dev/null)" &&
            [[ "$record" =~ ^($package[[:blank:]]$version)[[:blank:]]installed$ ]]; then
            printf '%s\n' "${BASH_REMATCH[1]}"
            return 0
        fi
    fi
    return 1
}
