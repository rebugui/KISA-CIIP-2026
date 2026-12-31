#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-55
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : FTP 계정 shell 제한
# @Description : FTP 계정의 Shell 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"
source "${SCRIPT_DIR}/lib/account_sources.sh"

audit_unix_ftp_accounts() {
    local etc="$1" file result configured="" checked violations uncertain account accounts=""
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 FTP 서비스 계정과 로컬 또는 디렉터리 서비스의 로그인 셸을 확인하세요."
    command_executed=""
    command_result="- 로컬 계정 목록: 조회 불가"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            /^[[:space:]]*(ftp_username|guest_username|anonymous_enable|guest_enable)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=[[:space:]]*/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (key ~ /_enable$/ && value !~ /^(YES|NO)$/) value="?"
                if (key ~ /_username$/ && value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) value="?"
                if (key in settings && settings[key] != value) value="?"
                settings[key]=value
            }
            END {
                if ("ftp_username" in settings) print settings["ftp_username"]
                else if (settings["anonymous_enable"] == "YES") print "ftp"
                if (settings["anonymous_enable"] == "?" || settings["guest_enable"] == "?") print "?"
                if (settings["guest_enable"] == "YES")
                    print ("guest_username" in settings ? settings["guest_username"] : "ftp")
            }
        ' "$file" 2>/dev/null); then
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            tolower($1) == "include" { print "?" }
            $1 ~ /^<\// {
                if (!depth) { print "?"; next }
                if (anonymous_depth == depth) {
                    if (tolower($1) == "</anonymous>" && account != "") print account
                    else print "?"
                    anonymous_depth=0
                }
                if (conditional[depth]) active_conditions--
                delete conditional[depth]
                depth--
                next
            }
            $1 ~ /^</ {
                depth++
                if (tolower($1) ~ /^<if/) {
                    conditional[depth]=1
                    active_conditions++
                }
                if (tolower($1) == "<anonymous") {
                    anonymous_depth=depth
                    account=(active_conditions ? "?" : "")
                }
                next
            }
            anonymous_depth && tolower($1) == "user" {
                value=$2
                if (value ~ /^"[^"]+"$/) value=substr(value, 2, length(value)-2)
                if (depth != anonymous_depth || value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ ||
                    (account != "" && account != value)) account="?"
                else account=value
            }
            END { if (depth) print "?" }
        ' "$file" 2>/dev/null); then
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    if [[ -n "${ref_ftp_accounts+x}" ]]; then ref_ftp_accounts="$configured"; fi
    if [[ -f "$etc/passwd" ]] && result=$(command_exec LC_ALL=C awk -F: -v configured="$configured" '
        BEGIN {
            candidates["ftp"]=0
            candidates["anonymous"]=0
            count=split(configured, accounts, ",")
            for (i=1; i<=count; i++) {
                if (accounts[i] == "?") unknown++
                else if (accounts[i] != "") candidates[accounts[i]]=1
            }
        }
        $1 in candidates {
            if (!rows[$1]++) names[++listed]=$1
            if (NF != 7 || $3 !~ /^[0-9]+$/) invalid[$1]=1
            else shells[$1]=$7
        }
        END {
            for (name in candidates) {
                if (rows[name] > 1 || invalid[name] || (!rows[name] && candidates[name])) unknown++
                else if (rows[name]) {
                    checked++
                    if (shells[name] !~ /^\/(bin|sbin|usr\/bin|usr\/sbin)\/(false|nologin)$/) violations++
                }
            }
            print checked+0, violations+0, unknown+0
            for (i=1; i<=listed; i++) {
                name=names[i]
                if (rows[name] == 1 && !invalid[name] &&
                    shells[name] !~ /^\/(bin|sbin|usr\/bin|usr\/sbin)\/(false|nologin)$/)
                    print name " (셸 " (shells[name] == "" ? "비어 있음" : shells[name]) ")"
            }
        }
    ' "$etc/passwd" 2>/dev/null); then
        read -r checked violations uncertain <<< "${result%%$'\n'*}"
        if (( violations > 0 )); then
            while IFS= read -r account; do
                ciip_display_name account "$account"
                accounts+=$'\n'"  - $account"
            done <<< "${result#*$'\n'}"
        fi
        printf -v command_result -- '- 확인한 로컬 FTP 계정: %s개\n- 제한 셸 미설정: %s개%s\n- 추가 확인: %s건' "$checked" "$violations" "$accounts" "$uncertain"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 FTP 계정에 로그인 차단 셸이 설정되어 있지 않습니다."
        elif (( checked > 0 && uncertain == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 FTP 계정에 로그인 차단 셸이 설정되어 있습니다."
        fi
    fi
}



ITEM_ID="U-55"
ITEM_NAME="FTP 계정 shell 제한"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 계정의 쉘을 통한 시스템 접근을 차단하기 위함"
GUIDELINE_THREAT="FTP 기본 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여되어 있지 않은 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 계정에 /bin/false 쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    local ref_ftp_accounts=""
    audit_unix_ftp_accounts /etc
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris ftp /etc
    apply_unix_service_state FTP
    ciip_account_gate passwd

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_file ftp_account /etc/passwd "FTP 대상 계정" "$ref_ftp_accounts"
    fi
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
