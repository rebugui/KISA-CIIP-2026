#!/bin/bash
source "$SCRIPT_DIR/lib/webtob_input.sh" || return 1

webtob_query() {
    local query="$1" format="$2" snapshot="$3"
    [[ "$format" == json || "$format" == yaml ]] || return 1
    [[ -f "$snapshot" && ! -L "$snapshot" ]] && (( $(wc -c < "$snapshot") <= 8388608 )) || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$snapshot" >/dev/null 2>&1 &&
        LC_ALL=C tr -d '\000' < "$snapshot" | cmp -s - "$snapshot" || return 1
    LC_ALL=C awk -v mode="$format" -v query="$query" -f "$SCRIPT_DIR/lib/webtob_structure.awk" \
        -f "$SCRIPT_DIR/lib/webtob_fields.awk" "$snapshot"
}
