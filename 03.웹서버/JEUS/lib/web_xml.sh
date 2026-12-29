#!/bin/bash
# Read bounded XML using the platform stylesheet and system xsltproc.
# Called only inside the web_xml_facts subshell. Keep each file and reason once for the report.
web_xml_reject() {
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        local log="$CIIP_COMMAND_LOG.xml-error" entry
        ciip_display_name entry "$file"
        entry+=": $1"
        (umask 077
         [[ ! -L "$log" ]] || exit 0
         [[ -f "$log" ]] && LC_ALL=C grep -Fqx -- "$entry" "$log" && exit 0
         printf '%s\n' "$entry" >> "$log") 2>/dev/null || true
    fi
    exit "${2:-1}"
}

web_xml_facts() (
    local stylesheet="$1" mode="$2" file="$3" tmp cleanup bytes quoted_file quoted_tmp
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || web_xml_reject "파일 없음 또는 읽을 수 없는 경로"
    command -v xsltproc >/dev/null 2>&1 || web_xml_reject "xsltproc 명령 없음"
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        declare -F ciip_web_temp >/dev/null || source "$SCRIPT_DIR/lib/web_service_state.sh" || web_xml_reject "기록 함수 로드 실패"
        ciip_web_temp tmp || web_xml_reject "임시 파일 생성 실패" 125
    else
        tmp=$(umask 077; mktemp) && [[ -f "$tmp" && ! -L "$tmp" ]] || web_xml_reject "임시 파일 생성 실패"
    fi
    printf -v cleanup 'rm -f -- %q' "$tmp"
    trap "$cleanup" EXIT
    local rc
    local -a codes
    head -c 8388609 < "$file" | cat > "$tmp" && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    rc=${codes[1]}
    (( rc )) || rc=${codes[0]}
    if declare -F command_raw >/dev/null; then
        command_quote "$file" quoted_file
        command_quote "$tmp" quoted_tmp
        command_raw "head -c 8388609 < $quoted_file | cat > $quoted_tmp" /dev/null "$rc"
    fi
    if (( codes[1] != 0 )); then
        if declare -F command_log_failed >/dev/null; then command_log_failed; fi
        web_xml_reject "임시 파일 저장 실패" 125
    fi
    (( codes[0] == 0 )) || web_xml_reject "파일 읽기 실패"
    bytes=$(wc -c < "$tmp") || web_xml_reject "파일 크기 확인 실패"
    (( bytes <= 8388608 )) || web_xml_reject "8 MiB 초과"
    LC_ALL=C tr -d '\000' < "$tmp" | cmp -s - "$tmp" || web_xml_reject "NUL 문자 또는 바이트 검사 실패"
    if LC_ALL=C grep -Eiq '<!DOCTYPE|<!ENTITY' "$tmp"; then web_xml_reject "DOCTYPE 또는 ENTITY 선언 포함"; fi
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
    ' "$tmp" || web_xml_reject "XML 선언 또는 문자 인코딩 확인 실패"
    local -a runner=()
    if (( bytes <= 8192 )) && declare -F command_value >/dev/null; then
        runner=(command_value)
    elif declare -F command_exec >/dev/null; then
        runner=(command_exec)
    fi
    ${runner[@]+"${runner[@]}"} xsltproc --nonet --novalid --nowrite --nomkdir --stringparam mode "$mode" \
        "$stylesheet" "$tmp" 2>/dev/null
)

# With web_evidence_details=1, one "- ..." line per limit follows the counts.
web_servlet_transfer_limits() {
    local facts_reader="$1" download="$3" file facts result
    shift 3
    local all="" unknown=0 shown_file
    for file in "$@"; do
        if facts=$("$facts_reader" limits "$file") &&
           [[ "${facts%%$'\n'*}" == ROOT$'\t'web-app$'\t'* && "$facts" == *$'\nLIMIT\t'* ]]; then
            shown_file=""
            if [[ -n "${web_evidence_details:-}" ]]; then ciip_display_name shown_file "$file"; fi
            all+="FILE"$'\t'"$shown_file"$'\n'"$facts"$'\n'
        else unknown=$((unknown+1)); fi
    done
    LIMIT_DETAILS="${web_evidence_details:-}" CIIP_PARTIAL="$unknown" CIIP_DOWNLOAD="$download" LC_ALL=C awk -F '\t' '
        BEGIN { partial=ENVIRON["CIIP_PARTIAL"]; download=ENVIRON["CIIP_DOWNLOAD"] }
        $1=="FILE" { source=$2; servlet="" }
        # An optional LIMITINFO row names the servlet of the next LIMIT row.
        $1=="LIMITINFO" { servlet=$2; gsub(/[[:cntrl:]]/, "?", servlet) }
        $1=="LIMIT" {
            file=($2 ? $3 : "-1"); request=($4 ? $5 : "-1")
            if ($2>1 || $4>1 || file !~ /^-?[0-9]+$/ || request !~ /^-?[0-9]+$/ || length(file)>19 || length(request)>19) partial++
            else if (file+0>0) limited++
            else if (request+0>0 || file+0==0 || request+0==0) partial++
            else unlimited++
            details=details "\n- 업로드 제한 " source (servlet=="" ? "" : " (서블릿 " servlet ")") ": max-file-size=" ($2 ? $3 : "미설정") ", max-request-size=" ($4 ? $5 : "미설정")
            servlet=""
        }
        END {
            result="MANUAL"
            if (unlimited || download=="UNLIMITED") result="VULNERABLE"
            else if (limited && !partial && (download=="LIMITED" || download=="DISABLED")) result="GOOD"
            print result,limited+0,unlimited+0,partial+0 (ENVIRON["LIMIT_DETAILS"]=="" ? "" : details)
        }
    ' <<< "$all"
}
