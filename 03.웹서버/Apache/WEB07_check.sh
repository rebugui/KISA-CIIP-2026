#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 불필요한파일제거
# @Description : 웹 서버 디렉터리 내의 불필요한 백업 파일, 샘플 파일, 테스트 파일 제거 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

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

ITEM_ID="WEB-07"
ITEM_NAME="불필요한파일제거"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

diagnose() {
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}"

    local diagnosis_result="UNKNOWN"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local unnecessary_files_found=""
    local web_root_dirs=()

    # Apache process check
    if command -v pgrep >/dev/null; then
        if ! pgrep -x "httpd" > /dev/null && ! pgrep -x "apache2" > /dev/null; then
            diagnosis_result="N/A"
            status="N/A"
            inspection_summary="Apache 웹 서버가 실행 중이 아닙니다."
            command_result="Apache process not found"
            command_executed="pgrep -x httpd; pgrep -x apache2"
            # Run-all 모드 확인

            # Run-all 모드 확인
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
        fi
    else
        echo "[INFO] pgrep command missing, skipping process check."
    fi

    # Find Apache configuration file and DocumentRoot
    local apache_conf_locations=(
        "/etc/apache2/apache2.conf"
        "/etc/httpd/conf/httpd.conf"
        "/usr/local/apache2/conf/httpd.conf"
    )
    local apache_conf=""

    for conf_file in "${apache_conf_locations[@]}"; do
        if [ -f "${conf_file}" ]; then
            apache_conf="${conf_file}"
            break
        fi
    done

    if [ -n "${apache_conf}" ]; then
        # Extract DocumentRoot paths
        local docroots=$(grep -E "^\s*DocumentRoot" "${apache_conf}" 2>/dev/null | grep -v "^\s*#" | awk '{print $2}' | tr -d '"' || true)

        # Also check sites-enabled for Ubuntu/Debian
        if [ -d "/etc/apache2/sites-available" ]; then
            local additional_roots=$(grep -rhE "^\s*DocumentRoot" /etc/apache2/sites-available/*.conf 2>/dev/null | grep -v "^\s*#" | awk '{print $2}' | tr -d '"' || true)
            docroots="${docroots}"$'\n'"${additional_roots}"
        fi

        # Collect unique web root directories
        for root in ${docroots}; do
            if [ -n "${root}" ] && [ -d "${root}" ]; then
                web_root_dirs+=("${root}")
            fi
        done
    fi

    # Default web directories if DocumentRoot not found
    if [ ${#web_root_dirs[@]} -eq 0 ]; then
        local default_dirs=("/var/www/html" "/var/www" "/usr/local/apache2/htdocs" "/srv/www")
        for dir in "${default_dirs[@]}"; do
            if [ -d "${dir}" ]; then
                web_root_dirs+=("${dir}")
            fi
        done
    fi

    # Patterns for unnecessary files
    local patterns=(
        "*.bak"
        "*.backup"
        "*.old"
        "*.orig"
        "*.save"
        "*~"
        "*.swp"
        "*.tmp"
        "*.temp"
        "*.sql"
        "*sample*"
        "*example*"
        "*test*"
        "*install*"
        "*setup*"
        "*readme*"
        "*.log"
        "*.dump"
    )

    # Search for unnecessary files
    local search_paths=""
    for web_dir in "${web_root_dirs[@]}"; do
        search_paths="${search_paths} ${web_dir}"
    done

    if [ -z "${search_paths}" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="웹 디렉터리를 찾을 수 없습니다. /var/www/html, DocumentRoot 등에서 수동으로 불필요한 파일(.bak, .old, sample, test 등)을 확인하세요."
        command_result="No web directories found"
        command_executed="ls -la /var/www/html /var/www /usr/local/apache2/htdocs 2>/dev/null"
        save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        verify_result_saved "${ITEM_ID}"
        return 0
    fi

    local -a names=()
    local default_pages=0 review=0 index found_files
    for pattern in "${patterns[@]}"; do
        if (( ${#names[@]} )); then
            names+=(-o)
        fi
        names+=(-name "$pattern")
    done
    for web_dir in "${web_root_dirs[@]}"; do
        if [[ "$web_dir" != /* || "$web_dir" == / || ! -r "$web_dir" || ! -x "$web_dir" ]]; then
            review=$((review + 1))
            continue
        fi
        index="$web_dir/index.html"
        if [[ -f "$index" && ! -L "$index" && -r "$index" ]] &&
            grep -Fq '<title>It works! Apache httpd</title>' "$index" &&
            grep -Fq '<p>It works!</p>' "$index"; then
            default_pages=$((default_pages + 1))
        fi
        if ! found_files="$(find -H "$web_dir" \( -type l -o \( -type f \( "${names[@]}" \) \) \) -print -quit 2>/dev/null)" ||
            [[ -n "$found_files" ]]; then
            review=$((review + 1))
        fi
    done
    command_executed="Apache document root and local default content inspection"
    command_result="조회한 경로 ${#web_root_dirs[@]}개, 기본 시작 페이지 ${default_pages}개, 추가 확인 경로 ${review}개"
    if (( default_pages )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="웹 서비스 경로에서 Apache 기본 시작 페이지를 확인했습니다."
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 서비스 경로 목록과 발견된 파일 후보의 필요 여부를 확인하세요."
    fi

    # Run-all 모드 확인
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

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
}

if true; then
    main "$@"
fi
