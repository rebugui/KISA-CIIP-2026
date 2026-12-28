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
    local command_result="" command_executed="FTP·Samba·NFS의 기본 설정에서 익명 및 게스트 접근 관련 증적 조회"
    local file count observed=0
    command_ran "파일 존재 확인: /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd/proftpd.conf /etc/samba/smb.conf /etc/exports /etc/pure-ftpd/conf/NoAnonymous"
    for file in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd/proftpd.conf /etc/samba/smb.conf /etc/exports; do
        [[ -f "$file" ]] || continue
        if count="$(command_ran "awk (익명·게스트 설정 행) $file"; awk -v file="$file" '
            { sub(/^[[:space:]]*/, ""); line=tolower($0) }
            line ~ /^[#;]/ || line == "" { next }
            file ~ /vsftpd/ && line ~ /^anonymous_enable[[:space:]]*=[[:space:]]*yes[[:space:]]*$/ { n++ }
            file ~ /proftpd/ && line ~ /^<anonymous([[:space:]]|>)/ { n++ }
            file ~ /samba/ && line ~ /^(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)[[:space:]]*$/ { n++ }
            file == "/etc/exports" { n++ }
            END { print n+0 }
        ' "$file" 2>/dev/null)"; then
            observed=$((observed + 1))
            if [[ "$file" == /etc/exports ]]; then
                command_result+="${file}: 주석·빈 줄을 제외한 전체 행 ${count}개 (익명 접근 허용 여부 미확인)"$'\n'
            else
                command_result+="${file}: 관련 설정 행 ${count}개"$'\n'
            fi
        else
            command_result+="${file}: 조회 불가"$'\n'
        fi
    done
    if [[ -f /etc/pure-ftpd/conf/NoAnonymous ]]; then
        local setting
        command_ran "파일 읽기: /etc/pure-ftpd/conf/NoAnonymous"
        if setting="$(< /etc/pure-ftpd/conf/NoAnonymous)" && [[ "$setting" == 1 || "$setting" == 0 ]]; then
            observed=$((observed + 1))
            command_result+="Pure-FTPd NoAnonymous=${setting}"$'\n'
        fi
    fi
    if [[ -f /etc/samba/smb.conf ]] && command -v testparm >/dev/null 2>&1; then
        local samba_config
        if samba_config="$(command_ran "testparm -s /etc/samba/smb.conf"; LC_ALL=C testparm -s /etc/samba/smb.conf 2>/dev/null)"; then
            local guest_allowed guest_only guest_mapping
            read -r guest_allowed guest_only guest_mapping < <(awk -F= '
                tolower($1) ~ /^[[:space:]]*guest ok[[:space:]]*$/ &&
                tolower($2) ~ /^[[:space:]]*yes[[:space:]]*$/ { allowed++ }
                tolower($1) ~ /^[[:space:]]*guest only[[:space:]]*$/ &&
                tolower($2) ~ /^[[:space:]]*yes[[:space:]]*$/ { only++ }
                tolower($1) ~ /^[[:space:]]*map to guest[[:space:]]*$/ &&
                tolower($2) !~ /^[[:space:]]*(never)?[[:space:]]*$/ { mapping++ }
                END { print allowed+0, only+0, mapping+0 }
            ' <<< "$samba_config")
            command_result+="Samba 구문 검증 결과 guest ok = Yes 선언 ${guest_allowed}개"$'\n'
            command_result+="Samba guest only = Yes 선언 ${guest_only}개, map to guest 매핑 선언 ${guest_mapping}개"$'\n'
        else
            command_result+="Samba 설정 구문 검증 실패"$'\n'
        fi
    fi
    if (( observed == 0 )); then
        command_result+="기본 경로에서 읽을 수 있는 공유 서비스 설정을 확인하지 못했습니다."
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
