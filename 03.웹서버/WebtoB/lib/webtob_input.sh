#!/bin/bash
# Snapshot local files and validate their bytes before passing text to awk.
webtob_snapshot() {
    web_snapshot "$1" "$2" &&
        LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$2" >/dev/null 2>&1 &&
        LC_ALL=C tr -d '\000' < "$2" | cmp -s - "$2"
}
webtob_format() {
    case "$1" in
        *.[Yy][Mm][Ll]|*.[Yy][Aa][Mm][Ll]) echo yaml ;;
        *.[Jj][Ss][Oo][Nn]) echo json ;;
        *)
            local -a runner=()
            if [[ "$1" == "$2" ]] && declare -F command_exec >/dev/null; then
                runner=(command_exec LC_ALL=C)
            fi
            LC_ALL=C ${runner[@]+"${runner[@]}"} awk 'NR==1 {sub(/^\357\273\277/,"")} NF { print ($0 ~ /^[[:space:]]*\{/ ? "json" : "text"); exit }' "$2" ;;
    esac
}
