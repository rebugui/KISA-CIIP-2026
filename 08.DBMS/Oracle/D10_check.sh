#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 원격에서 DB 서버로의 접속 제한
# @Description : Oracle 리스너 원격 접속 제한 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

oracle_require_local_host

# Report the sqlnet.ora that the running listener reads, from the directory of its parameter file.
# Appends to evidence. Sets limited=1 when the file lists single IPs only, and restricted=1 when
# the listener also started with that list.
# Uses output, listener, evidence, limited and restricted from diagnose.
oracle_valid_nodes() {
    local config directory file rows line key display alias listener_file_age listener_file_mtime_before
    alias="$(sed -n 's/^Alias[[:blank:]][[:blank:]]*\([^[:space:]][^[:space:]]*\)[[:space:]]*$/\1/p' <<< "$output" | tr '[:lower:]' '[:upper:]')"
    config="$(sed -n 's/^Listener Parameter File[[:blank:]][[:blank:]]*\(\/.*\)$/\1/p' <<< "$output")"
    directory="${config%/*}"
    if [[ "$config" != /* || "$config" =~ [[:cntrl:]] || ! -d "$directory" || ! -x "$directory" ||
          "$alias" != "$(printf '%s' "$listener" | tr '[:lower:]' '[:upper:]')" ]]; then
        evidence+=$'\n- 접속 제한 설정(sqlnet.ora): 리스너의 설정 디렉터리 확인 불가'
        return 0
    fi
    file="$directory/sqlnet.ora"
    ciip_display_name display "$file"
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        evidence+=$'\n'"- 접속 제한 설정: 파일 없음 ($display)"
        return 0
    fi
    if [[ ! -f "$file" || ! -r "$file" ]] ||
       ! rows="$(ciip_exec_with_display "" " < $(command_quote "$file")" LC_ALL=C awk '
            function trim(text) { sub(/^[[:space:]]+/, "", text); sub(/[[:space:]]+$/, "", text); return text }
            function single_ip(text,    octet, i) {
                if (text ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/) {
                    split(text, octet, ".")
                    for (i=1; i<=4; i++) if (length(octet[i]) > 3 || octet[i] > 255) return 0
                    return octet[1] > 0
                }
                return text ~ /^[0-9A-Fa-f:]+$/ && text ~ /:.*:/ && text ~ /[1-9A-Fa-f]/
            }
            function finish(    at, key, value) {
                if (record == "") return
                at=index(record, "="); key=toupper(trim(substr(record, 1, at-1))); value=trim(substr(record, at+1))
                if (!at) unclear=1
                else if (key == "IFILE") unclear=1
                else if (key ~ /^TCP[.](VALIDNODE_CHECKING|INVITED_NODES|EXCLUDED_NODES)$/) {
                    print key "=" value
                    if (key in values) unclear=1
                    values[key]=value
                }
                record=""
            }
            {
                sub(/\r$/, ""); sub(/#.*/, "")
                if ($0 ~ /^[[:space:]]*$/) next
                # An indented line continues the parameter above it.
                if ($0 ~ /^[[:space:]]/ && $0 !~ /^[[:space:]]+[A-Za-z][A-Za-z0-9_.]*[[:space:]]*=/) record=record " " trim($0)
                else {
                    if ($0 ~ /^[[:space:]]/ || $0 !~ /=/) unclear=1
                    finish(); record=$0
                }
            }
            END {
                finish()
                nodes=values["TCP.INVITED_NODES"]
                if (nodes ~ /^[(].*[)]$/) nodes=substr(nodes, 2, length(nodes)-2)
                count=split(nodes, node, ",")
                for (i=1; i<=count; i++) if (!single_ip(trim(node[i]))) unclear=1
                print "RESULT=" (!unclear && count && toupper(values["TCP.VALIDNODE_CHECKING"]) == "YES" ? "LIMITED" : "REVIEW")
            }
        ' < "$file")"; then
        evidence+=$'\n'"- 접속 제한 설정: 읽기 불가 ($display)"
        return 0
    fi
    command_exec cat -- "$file" >/dev/null 2>&1 || :
    evidence+=$'\n'"- 접속 제한 설정 파일: $display"
    for key in TCP.VALIDNODE_CHECKING TCP.INVITED_NODES TCP.EXCLUDED_NODES; do
        line="$(sed -n "s/^$key=//p" <<< "$rows")"
        ciip_display_name display "${line:-설정 없음}"
        evidence+=$'\n'"- $(tr '[:upper:]' '[:lower:]' <<< "$key"): $display"
    done
    if [[ "$rows" == *RESULT=LIMITED ]]; then limited=1; fi
    oracle_listener_file_age "$output" "$file"
    if [[ "$listener_file_age" == unknown ]]; then
        evidence+=$'\n- 접속 제한 설정의 적용 여부: 리스너 시작 시각과 비교 불가'
    elif [[ "$listener_file_age" == zone ]]; then
        evidence+=$'\n- 접속 제한 설정의 적용 여부: 리스너 시작 전후 하루 안에 파일이 바뀌었고 시간대를 확인할 수 없어 확인 필요'
    elif [[ "$listener_file_age" == after ]]; then
        evidence+=$'\n- 접속 제한 설정의 적용 여부: 리스너 시작 이후 또는 같은 초에 파일이 바뀌어 확인 필요'
    elif [[ -n "${TNS_ADMIN:-}" && ! "$TNS_ADMIN" -ef "$directory" ]]; then
        evidence+=$'\n- 접속 제한 설정의 적용 여부: TNS_ADMIN이 리스너 설정 디렉터리와 달라 확인 필요'
    else
        evidence+=$'\n- 접속 제한 설정의 적용 여부: 리스너 시작 전에 수정됨'
        restricted=$limited
    fi
}

diagnose() {
    local listener="${CIIP_ORACLE_LISTENER:-LISTENER}"
    local output endpoints limited=0 restricted=0
    local result="MANUAL" status="수동진단" evidence="- 리스너 접속 주소: 확인 불가"
    local summary="지정한 Oracle 리스너의 실행 중인 접속 주소를 확인하세요."

    if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
        output="$(oracle_listener_status "$listener" 2>/dev/null)"; then
        if endpoints="$(awk '
            /^Listening Endpoints Summary[.]*[[:space:]]*$/ { sections++; active=1; next }
            /^Services Summary[.]*[[:space:]]*$/ || /^The listener supports no services/ {
                if (active) closed++
                active=0
                next
            }
            !active || /^[[:space:]]*$/ { next }
            {
                line=tolower($0)
                total++
                rest=$0
                before=found; known=local_count+network
                while (match(tolower(rest), /\(host=[^()]+\)\(port=[0-9]+\)|\(protocol=ipc\)/)) {
                    part=substr(rest,RSTART,RLENGTH)
                    addresses[++found]=(tolower(part)=="(protocol=ipc)" ? "IPC" : part)
                    rest=substr(rest,RSTART+RLENGTH)
                }
                if (before==found) unknown++
                if (line ~ /^[[:space:]]*\(description=\(address=\(protocol=ipc\)\(key=[^()]+\)\)\)[[:space:]]*$/ ||
                    line ~ /^[[:space:]]*\(description=\(address=\(protocol=tcps?\)\(host=(127[.]0[.]0[.]1|::1)\)\(port=[0-9]+\)\)\)[[:space:]]*$/) local_count++
                else if (line ~ /^[[:space:]]*\(description=\(address=\(protocol=tcps?\)\(host=[^()]+\)\(port=[0-9]+\)\)\)[[:space:]]*$/) network++
                # Mark the addresses that keep the allow list from deciding the verdict.
                if (known==local_count+network) for (i=before+1; i<=found; i++) other[i]=1
            }
            END {
                if (sections != 1 || closed != 1 || !total) exit 1
                print total, local_count+0, found+0, unknown+0, network+0
                for (i=1; i<=found; i++) print (i in other ? "?" : " ") addresses[i]
            }
        ' <<< "$output")"; then
            local total local_count found unknown network address display unconfirmed=""
            read -r total local_count found unknown network <<< "$endpoints"
            evidence="- 리스너: ${listener}"$'\n'"- 접속 주소: ${found}개"$'\n'"- 판정 대상: ${total}행 (루프백 또는 IPC로 확인: ${local_count}행)"
            if (( unknown )); then
                evidence+=$'\n'"- 주소 형식 확인 필요: ${unknown}행"
            fi
            while (( found )) && IFS= read -r address; do
                ciip_display_name display "${address:1}"
                evidence+=$'\n'"- 리스너 주소: $display"
                if [[ "$address" == \?* ]]; then unconfirmed+=$'\n'"- 접속 제한 적용 여부 미확인: $display"; fi
            done <<< "${endpoints#*$'\n'}"
            if (( total == local_count )); then
                result="GOOD" status="양호"
                summary="지정한 Oracle 리스너가 루프백 또는 로컬 IPC에서만 접속을 수신합니다."
            else
                summary="루프백 또는 IPC로 확정할 수 없는 접속 주소가 있습니다. 허용 IP 정책과 실제 접속 제한을 대조하세요."
                oracle_valid_nodes
                if (( restricted && total == local_count + network )); then
                    result="GOOD" status="양호"
                    summary="리스너의 sqlnet.ora에서 지정한 개별 IP에서만 접속할 수 있도록 제한되어 있습니다."
                elif (( limited )); then
                    evidence+="$unconfirmed"
                fi
            fi
        fi
    fi
    if ! command -v lsnrctl >/dev/null 2>&1; then evidence+=$'\n- lsnrctl: 명령 없음'; fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
