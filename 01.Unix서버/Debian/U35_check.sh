#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : U-35
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 공유 서비스에 대한 익명 접근 제한 설정
# @Description : FTP 익명 접근 제한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_service_config.sh" || exit 1
command_log_start

ITEM_ID="U-35"
ITEM_NAME="공유 서비스에 대한 익명 접근 제한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="공유 서비스의 익명 접근을 제한하여 중요 정보의 노출을 방지하기 위함"
GUIDELINE_THREAT="공유 서비스의 익명 접근을 허용할 경우, 비인가자의 무단 접근으로 인한 중요 정보 탈취 또는 변조, 악성 코드 유포 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="공유 서비스에 대해 익명 접근을 제한한 경우"
GUIDELINE_CRITERIA_BAD="공유 서비스에 대해 익명 접근을 허용한 경우"
GUIDELINE_REMEDIATION="공유 서비스의 익명 접근 제한 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="FTP, Samba 및 NFS의 활성 구성을 확인하고 익명 접근 허용 여부를 대조하세요."
    local command_result=""
    local file count observed=0 display samba_config=""
    command_none "기본 경로에 FTP·Samba·NFS 설정 파일이 없음"
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd.conf /etc/proftpd/proftpd.conf /etc/samba/smb.conf /etc/exports; do
        [[ -f "$file" ]] || continue
        command_read_files "$file"
        if count="$(command_exec awk -v file="$file" '
            { sub(/^[[:space:]]*/, ""); line=tolower($0) }
            line ~ /^[#;]/ || line == "" { next }
            file ~ /samba/ && line ~ /^\[/ { section=$0; sub(/[[:space:]]+$/, "", section); section=" " section }
            file ~ /vsftpd/ && line ~ /^anonymous_enable[[:space:]]*=[[:space:]]*yes[[:space:]]*$/ { note() }
            file ~ /proftpd/ && line ~ /^<anonymous([[:space:]]|>)/ { note() }
            file ~ /samba/ && line ~ /^(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)[[:space:]]*$/ { note() }
            file == "/etc/exports" { n++ }
            function note() { n++; rows=rows "\n" NR section " " $0 }
            END { print n+0 rows }
        ' "$file" 2>/dev/null)"; then
            observed=$((observed + 1))
            if [[ "$file" == /etc/exports ]]; then
                command_result+="- ${file}: 주석·빈 줄을 제외한 전체 행 ${count}개 (익명 접근 허용 여부는 확인하지 않음)"$'\n'
            else
                command_result+="- ${file}: 익명·게스트 허용 설정 행 ${count%%$'\n'*}개"$'\n'
                while [[ "$count" == *$'\n'* ]]; do
                    count=${count#*$'\n'}
                    ciip_display_name display "${count%%$'\n'*}"
                    command_result+="  - ${file}:$display"$'\n'
                done
            fi
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    if [[ -f /etc/pure-ftpd/conf/NoAnonymous ]]; then
        local setting
        command_read /etc/pure-ftpd/conf/NoAnonymous
        if setting="$(< /etc/pure-ftpd/conf/NoAnonymous)" && [[ "$setting" == 1 || "$setting" == 0 ]]; then
            observed=$((observed + 1))
            command_result+="- Pure-FTPd NoAnonymous: ${setting}"$'\n'
        fi
    fi
    if [[ -f /etc/samba/smb.conf ]] && command -v testparm >/dev/null 2>&1; then
        if samba_config="$(command_exec LC_ALL=C testparm -s /etc/samba/smb.conf 2>/dev/null)"; then
            local guest_allowed guest_only guest_mapping
            count=$(awk -F= '
                /^[[:space:]]*\[/ { section=$0; sub(/^[[:space:]]+/, "", section) }
                tolower($1) ~ /^[[:space:]]*guest ok[[:space:]]*$/ &&
                tolower($2) ~ /^[[:space:]]*yes[[:space:]]*$/ { allowed++; names=names "\n" section }
                tolower($1) ~ /^[[:space:]]*guest only[[:space:]]*$/ &&
                tolower($2) ~ /^[[:space:]]*yes[[:space:]]*$/ { only++ }
                tolower($1) ~ /^[[:space:]]*map to guest[[:space:]]*$/ &&
                tolower($2) !~ /^[[:space:]]*(never)?[[:space:]]*$/ { mapping++ }
                END { print allowed+0, only+0, mapping+0 names }
            ' <<< "$samba_config")
            read -r guest_allowed guest_only guest_mapping <<< "${count%%$'\n'*}"
            command_result+="- Samba guest ok = Yes 선언: ${guest_allowed}개"$'\n'
            while [[ "$count" == *$'\n'* ]]; do
                count=${count#*$'\n'}
                ciip_display_name display "${count%%$'\n'*}"
                command_result+="  - $display"$'\n'
            done
            command_result+="- Samba guest only = Yes 선언: ${guest_only}개"$'\n'
            command_result+="- Samba map to guest 매핑 선언: ${guest_mapping}개"$'\n'
        else
            samba_config=""
            command_result+="- Samba 설정 구문 검증: 실패"$'\n'
        fi
    fi
    if (( observed == 0 )); then
        command_result+="- 공유 서비스 설정: 기본 경로에서 읽을 수 있는 파일 없음"
    fi
    command_result="${command_result%$'\n'}"

    local service_state service_evidence kind all_stopped=true states=""
    local -a kinds=()
    for kind in ftp samba nfs; do
        read_linux_service_state "$kind"
        [[ "$service_state" == stopped ]] || all_stopped=false
        kinds+=("$service_state")
        states+="- $kind"$'\n'"$service_evidence"$'\n'
    done
    command_result="$states$command_result"
    if [[ "$all_stopped" == true ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="FTP, Samba, NFS의 알려진 서버 프로그램과 기본 포트 수신, 동작하는 온디맨드 기동 설정이 없어 해당 없음입니다."
    else
        judge_share_anonymous /etc/vsftpd.conf "${kinds[@]}" "$samba_config"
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
