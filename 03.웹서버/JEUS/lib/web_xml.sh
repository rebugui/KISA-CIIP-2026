#!/bin/bash
# Read bounded XML using the platform stylesheet and system xsltproc.
web_xml_facts() (
    local stylesheet="$1" mode="$2" file="$3" tmp
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || exit 1
    command -v xsltproc >/dev/null 2>&1 || exit 1
    tmp=$(mktemp) || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    head -c 8388609 < "$file" > "$tmp" && (( $(wc -c < "$tmp") <= 8388608 )) || exit 1
    LC_ALL=C tr -d '\000' < "$tmp" | cmp -s - "$tmp" || exit 1
    if LC_ALL=C grep -Eiq '<!DOCTYPE|<!ENTITY' "$tmp"; then exit 1; fi
    # Check the entire declaration even if encoding is written on another line.
    LC_ALL=C awk '
        NR==1 { sub(/^\357\273\277/,"") }
        !started {
            sub(/^[[:space:]]*/, "")
            if (!$0) next
            if (substr($0,1,1)!="<") exit 1
            if ($0 !~ /^<\?xml([[:space:]]|$)/) exit 0
            started=1
        }
        { decl=decl " " tolower($0) }
        length(decl)>16384 { exit 1 }
        /\?>/ {
            sub(/\?>.*/, "", decl)
            if (decl ~ /encoding[[:space:]]*=/ &&
                decl !~ /encoding[[:space:]]*=[[:space:]]*"(utf-8|us-ascii)"/ &&
                decl !~ ("encoding[[:space:]]*=[[:space:]]*" sprintf("%c",39) "(utf-8|us-ascii)" sprintf("%c",39))) exit 1
            exit 0
        }
    ' "$tmp" || exit 1
    if type command_ran >/dev/null 2>&1; then command_ran "xsltproc --stringparam mode $mode $stylesheet $file"; fi
    xsltproc --nonet --novalid --nowrite --nomkdir --stringparam mode "$mode" \
        "$stylesheet" "$tmp" 2>/dev/null
)

web_servlet_transfer_limits() {
    local facts_reader="$1" download="$3" file facts result
    shift 3
    local all="" unknown=0
    for file in "$@"; do
        if facts=$("$facts_reader" limits "$file") &&
           [[ "${facts%%$'\n'*}" == ROOT$'\t'web-app$'\t'* && "$facts" == *$'\nLIMIT\t'* ]]; then
            all+="$facts"$'\n'
        else unknown=$((unknown+1)); fi
    done
    LC_ALL=C awk -F '\t' -v partial="$unknown" -v download="$download" '
        $1=="LIMIT" {
            file=($2 ? $3 : "-1"); request=($4 ? $5 : "-1")
            if ($2>1 || $4>1 || file !~ /^-?[0-9]+$/ || request !~ /^-?[0-9]+$/ || length(file)>19 || length(request)>19) partial++
            else if (file+0>0) limited++
            else if (request+0>0 || file+0==0 || request+0==0) partial++
            else unlimited++
        }
        END {
            result="MANUAL"
            if (unlimited || download=="UNLIMITED") result="VULNERABLE"
            else if (limited && !partial && (download=="LIMITED" || download=="DISABLED")) result="GOOD"
            print result,limited+0,unlimited+0,partial+0
        }
    ' <<< "$all"
}
