#!/bin/bash
# WebtoB 5 reads http.m from its installation directory. An explicit path always wins.
if [[ -z "${CIIP_WEBTOB_CONFIG:-}" && "${WEBTOBDIR:-}" == /* && -f "${WEBTOBDIR%/}/config/http.m" ]]; then
    export CIIP_WEBTOB_CONFIG="${WEBTOBDIR%/}/config/http.m"
fi

# A scan keeps its counter line first. Report-only details follow in input order.
webtob_input_note() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local path="$1" reason="$2"
    if [[ -z "$reason" ]]; then
        if [[ -L "$path" ]]; then reason="심볼릭 링크로 확인 불가"
        elif [[ ! -f "$path" || ! -r "$path" ]]; then reason="파일 없음 또는 읽기 불가"
        else reason="내용 읽기 또는 형식 확인 불가"; fi
    fi
    local shown_path
    ciip_display_name shown_path "$path"
    details+=$'\n'"- $shown_path: $reason"
}

webtob_append_details() {
    if [[ "$1" == *$'\n'* ]]; then evidence+=$'\n'"${1#*$'\n'}"; fi
}

# Snapshot local files and validate their bytes before passing text to awk.
webtob_text() {
    LC_ALL=C CIIP_WEBTOB_KEYS="$1" CIIP_WEBTOB_SECTION="$2" awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$3"
}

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

# Keep only displayable fields in the command log, including for incomplete TLS references.
webtob_text_notes() (
    local kind="$1" keys file display rows line
    local -a web_source
    shift
    source "$SCRIPT_DIR/lib/web_service_state.sh" || exit
    case "$kind" in
        Options) keys=OPTIONS,DIRINDEX ;;
        SSLFLAG) keys=SSLFLAG,SSLNAME,CERTIFICATEFILE,CERTIFICATEKEYFILE ;;
        Upload) keys=UPLOAD,UPLOADDIR,UPLOADPATH,UPLOAD_DIR,UPLOAD_PATH,UPLOADTEMP,UPLOADTEMPDIR,UPLOADSIZE,MAXUPLOADSIZE ;;
        Docroot) keys=DOCROOT ;;
    esac
    if (( ! $# )); then printf '\n- 참고 %s: 확인 불가' "$kind"; fi
    while (( $# )); do
        case "$1" in
            --endpoint) shift 3 || break; continue ;;
            --ca-file|--loopback) shift 2 || break; continue ;;
            --*) break ;;
        esac
        file=$1
        shift
        ciip_display_name display "$file"
        [[ "$file" == /* ]] || file="./$file"
        web_source=(env "CIIP_WEBTOB_KEYS=$keys" CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$file")
        if [[ ! -f "$file" || -L "$file" || ! -r "$file" ]] || ! (( $(wc -c < "$file") <= 8388608 )); then
            rows="확인 불가"
        elif [[ "$(webtob_format "$file" "$file")" != text ]]; then
            rows="텍스트 설정 확인 불가"
        elif ! rows=$(ciip_web_filter awk -F '\t' '
            {
                id=$1 SUBSEP $2
                if ($1=="NODE") node=1
                if ($3=="@" && $1~/^(NODE|VHOST)$/) {service[++n]=id; label[id]=$1 " " $2 " " $6 "행"}
                if ($1=="SSL" && $3~/^CERTIFICATE(KEY)?FILE$/) print $1, $2, $6 "행", $3 "=" $4
                if ($3=="SSLNAME" || $3=="SSLFLAG") prop[id,$3]=$4
                if ($3=="@") next
                if (kind=="Options" && $1~/^(NODE|VHOST|URI|URL|DIRECTORY)$/)
                    print $1, $2, $6 "행", ($3=="OPTIONS"?"Options":"DirIndex"), $4
                if (kind=="Docroot" && $1~/^(NODE|VHOST)$/) print $1, $2, $6 "행 Docroot", $4
                if (kind=="Upload")
                    print $1, $2, $6 "행", $3, $4
            }
            END {
                if (!node) exit 2
                if (kind=="SSLFLAG") for (i=1;i<=n;i++) {
                    id=service[i]; flag=prop[id,"SSLFLAG"]; ref=prop[id,"SSLNAME"]
                    print label[id], "SSLFLAG=" (flag==""?"미지정":flag), "SSLNAME=" (ref==""?"미지정":ref)
                }
            }' "kind=$kind" -); then
            rows="확인 불가"
        fi
        if [[ "$rows" == *$'\n'* ]]; then
            line=$(awk 'END {print NR}' <<< "$rows")
            if (( line > 20 )); then
                printf '\n- 참고 %s [%s]: 총 %d행 (앞 20행만 표시, 나머지 생략)' "$kind" "$display" "$line"
                rows=$(awk 'NR<=20' <<< "$rows")
            fi
        fi
        while IFS= read -r line; do
            printf '\n- 참고 %s [%s]: %s' "$kind" "$display" "${line:-해당 설정 없음}"
        done <<< "$rows"
    done
)
