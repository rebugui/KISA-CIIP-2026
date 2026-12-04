#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-57
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : Ftpusers 파일 설정
# @Description : ftpusers 파일에 불필요한 계정 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/command_validator.sh"
source "${LIB_DIR}/timeout_handler.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"
source "${LIB_DIR}/metadata_parser.sh"


ITEM_ID="U-57"
ITEM_NAME="Ftpusers 파일 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="root 계정의 FTP 직접 접속을 제한하여 root 비밀번호 정보 노출을 방지하기 위함"
GUIDELINE_THREAT="FTP 서비스에 root 계정으로 접근할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 관리자 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="root 계정 접속을 차단한 경우"
GUIDELINE_CRITERIA_BAD="root 계정 접속을 허용한 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 root 계정으로 직접 접속할 수 없도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 FTP 데몬이 root 차단 목록을 실제로 사용하는지 확인하세요."
    local command_result="" command_executed="기본 ftpusers 파일의 활성 root 항목, vsftpd PAM 차단 규칙과 사용자 거부 목록 조회"
    local file count observed=0
    for file in /etc/ftpusers /etc/vsftpd/ftpusers /etc/pure-ftpd/ftpusers /etc/proftpd/ftpusers; do
        [[ -e "$file" || -L "$file" ]] || continue
        observed=$((observed + 1))
        if [[ -f "$file" ]] && count="$(awk '
            { sub(/#.*/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
            $0 == "root" { n++ }
            END { print n+0 }
        ' "$file" 2>/dev/null)"; then
            command_result+="${file} root 차단 항목 ${count}건"$'\n'
        else
            command_result+="${file} 조회 불가"$'\n'
        fi
    done
    if (( observed == 0 )); then
        command_result+="기본 경로의 ftpusers를 찾지 못했습니다."$'\n'
    fi
    if [[ -f /etc/pam.d/vsftpd ]] && count="$(awk '
        { sub(/#.*/, "") }
        $1 == "auth" && $2 ~ /^(required|requisite)$/ && $3 ~ /(^|\/)pam_listfile[.]so$/ {
            user=deny=file=0
            for (i=4;i<=NF;i++) {
                if ($i == "item=user") user=1
                if ($i == "sense=deny") deny=1
                if ($i == "file=/etc/ftpusers") file=1
            }
            if (user && deny && file) n++
        }
        END { print n+0 }
    ' /etc/pam.d/vsftpd 2>/dev/null)"; then
        command_result+="vsftpd PAM의 /etc/ftpusers 차단 규칙 ${count}건"$'\n'
    fi
    local config userlist
    for config in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$config" ]] || continue
        userlist="$(awk -F= '
            $1 == "userlist_enable" { enable=$2 }
            $1 == "userlist_deny" { deny=$2 }
            $1 == "userlist_file" { file=$2 }
            END { if (enable == "YES" && (deny == "" || deny == "YES") && file ~ /^\//) print file }
        ' "$config" 2>/dev/null)" || continue
        if [[ -n "$userlist" && -f "$userlist" ]] &&
           count="$(awk '$0 == "root" { n++ } END { print n+0 }' "$userlist" 2>/dev/null)"; then
            command_result+="vsftpd 사용자 거부 목록의 root 항목 ${count}건"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"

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
