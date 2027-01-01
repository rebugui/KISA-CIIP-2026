#!/bin/bash
# Saved HTTP exchanges only. Keep binary data in bounded private files.
vendor_error_text() {
    local source="$1" strip_bom="$2" target="$3" last
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$source" >/dev/null 2>&1 &&
        LC_ALL=C tr -d '\000' < "$source" | cmp -s - "$source" || return 1
    last=$(tail -c 1 "$source" | od -An -tu1) || return 1
    LC_ALL=C CIIP_BOM="$strip_bom" CIIP_NEWLINE="${last//[[:space:]]/}" awk '
        BEGIN { bom=ENVIRON["CIIP_BOM"]; newline=ENVIRON["CIIP_NEWLINE"] }
        NR>1 { sub(/\r$/, "", prev); printf "%s\n", prev }
        NR==1 && bom==1 { sub(/^\357\273\277/, "") }
        { prev=$0 }
        END {
            if (NR && newline==10) { sub(/\r$/, "", prev); printf "%s\n", prev }
            else if (NR) printf "%s",prev
        }' "$source" > "$target"
}

vendor_error_gunzip() {
    local source="$1" target="$2" size offset magic_offsets
    command -v gzip >/dev/null 2>&1 || return 1
    # A gzip header can also occur inside valid compressed data. Check a
    # possible member boundary by testing the preceding complete stream.
    magic_offsets=$(LC_ALL=C grep -abo $'\037\213\010' "$source" |
        LC_ALL=C awk -F: 'NR>16 { exit 1 } { print $1 }') || return 1
    [[ "${magic_offsets%%$'\n'*}" == 0 ]] || return 1
    size=$(wc -c < "$source") || return 1
    (( size >= 18 )) || return 1
    gzip -dc < "$source" 2>/dev/null | head -c 8388609 > "$target" || return 1
    (( $(wc -c < "$target") <= 8388608 )) || return 1
    while IFS= read -r offset; do
        if (( offset > 0 )) && head -c "$offset" "$source" | gzip -t 2>/dev/null; then return 1; fi
    done <<< "$magic_offsets"
    # A strict single member ceases to decode successfully if its footer is cut.
    if head -c "$((size-1))" "$source" | gzip -dc >/dev/null 2>&1; then return 1; fi
    return 0
}

vendor_error_case() {
    local code="$1" approved="$2" response="$3" is_default="$4" dir="$5" parser="$SCRIPT_DIR/lib/error_capture.awk"
    local metadata offset valid length framing coding size counts exposed partial unresolved found input
    web_snapshot "$response" "$dir/raw" || return 2
    metadata=$(LC_ALL=C awk -f "$parser" mode=frame "expected=$code" "$dir/raw") || return 1
    read -r offset valid length framing coding <<< "$metadata"
    size=$(wc -c < "$dir/raw") || return 1
    (( size >= offset )) || return 1
    head -c "$offset" "$dir/raw" > "$dir/headers" || return 1
    counts=$(web_header_scan "$dir/headers") || return 1
    read -r exposed partial unresolved <<< "$counts"
    if (( exposed )); then printf 'bad\n'; return; fi
    [[ "$valid" == valid ]] || return 1
    [[ "$length" == - || "$length" == "$((size-offset))" ]] || return 1
    tail -c "+$((offset+1))" "$dir/raw" > "$dir/entity" || return 1
    input="$dir/entity"
    if [[ "$framing" == chunked ]]; then
        LC_ALL=C od -An -v -tu1 "$input" |
            LC_ALL=C awk -f "$parser" mode=chunk - > "$dir/dechunked" || return 1
        input="$dir/dechunked"
    fi
    if [[ "$coding" == gzip ]]; then
        vendor_error_gunzip "$input" "$dir/decoded" || return 1
        input="$dir/decoded"
    fi
    vendor_error_text "$input" 0 "$dir/body" || return 1
    found=$(LC_ALL=C awk -f "$parser" mode=leak "$dir/body") || return 1
    if [[ "$found" == yes ]]; then printf 'bad\n'; return; fi
    # A default page without any disclosure is not a violation by the label alone.
    [[ "$is_default" != 1 ]] || return 1
    [[ "$found" == no && "$unresolved" == 0 ]] || return 1
    web_snapshot "$approved" "$dir/template" &&
        vendor_error_text "$dir/template" 1 "$dir/approved" &&
        [[ -s "$dir/approved" ]] || return 3
    cmp -s "$dir/approved" "$dir/body" || {
        if [[ $? == 1 ]]; then return 4; fi
        return 3
    }
    printf 'good\n'
}

vendor_error_pages() (
    set -o pipefail
    local -a required=(404 500) cases=() defaults=()
    local seen=" " code type approved response answer tmp good=0 bad=0 unknown=0
    local details="" shown_response reason rc compared=0
    tmp=$(mktemp -d) || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    while (( $# )); do
        case "$1" in
            --required)
                shift; required=()
                [[ "${1:-}" =~ ^[45][0-9]{2}$ ]] || return 1
                while (( $# )) && [[ "$1" != --* ]]; do
                    [[ "$1" =~ ^[45][0-9]{2}$ ]] || return 1
                    case " ${required[*]-} " in *" $1 "*) ;; *) required+=("$1") ;; esac
                    shift
                done ;;
            --case) (( $# >= 4 )) || return 1; cases+=(0 "$2" "$3" "$4"); shift 4 ;;
            --default) (( $# >= 3 )) || return 1; defaults+=(1 "$2" "" "$3"); shift 3 ;;
            *) return 1 ;;
        esac
    done
    set -- ${cases[@]+"${cases[@]}"} ${defaults[@]+"${defaults[@]}"}
    while (( $# )); do
        type="$1"; code="$2"; approved="$3"; response="$4"; shift 4
        case " ${required[*]} " in *" $code "*) ;; *) unknown=$((unknown+1)); continue ;; esac
        case "$seen" in
            *" $code "*)
                unknown=$((unknown+1))
                ciip_display_name shown_response "$response"
                details+=$'\n'"- HTTP $code, 응답 파일 $shown_response (중복 제출로 검사하지 않음)"
                continue ;;
        esac
        seen+="$code "
        rc=0
        answer=$(vendor_error_case "$code" "$approved" "$response" "$type" "$tmp") || { rc=$?; answer=unknown; }
        case "$answer" in
            good) good=$((good+1)) ;;
            bad)
                bad=$((bad+1))
                ciip_display_name shown_response "$response"
                details+=$'\n'"- 기본 페이지 또는 정보 노출: HTTP $code, 응답 파일 $shown_response" ;;
            *)
                unknown=$((unknown+1))
                case "$rc" in
                    2) reason="응답 파일 읽기 실패" ;;
                    3) reason="승인 본문 대조 실패"; compared=$((compared+1)) ;;
                    4) reason="승인 본문 불일치"; compared=$((compared+1)) ;;
                    *) reason="응답 형식과 내용 확인 필요" ;;
                esac
                ciip_display_name shown_response "$response"
                details+=$'\n'"- 확인 불가: HTTP $code, 응답 파일 $shown_response ($reason)" ;;
        esac
    done
    for code in "${required[@]}"; do
        case "$seen" in *" $code "*) continue ;; esac
        unknown=$((unknown+1))
        details+=$'\n'"- 응답 미제출: HTTP $code"
    done
    local verdict=MANUAL
    if (( bad )); then verdict=VULNERABLE
    elif (( good==${#required[@]} && !unknown )); then verdict=GOOD; fi
    printf '%s %d %d %d %d %d%s\n' "$verdict" "${#required[@]}" "$good" "$bad" "$unknown" "$((good+bad+compared))" "$details"
)
