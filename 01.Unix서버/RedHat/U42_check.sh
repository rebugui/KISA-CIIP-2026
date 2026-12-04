#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-42
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : 불필요한 RPC 서비스 비활성화
# @Description : nfs-server, rpcbind 서비스 비활성화 확인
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


ITEM_ID="U-42"
ITEM_NAME="불필요한 RPC 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="많은 취약점(버퍼 오버 플로우, DoS, 원격 실행 등)이 존재하는 RPC 서비스를 비활성화하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="RPC 서비스의 취약점을 통해 비인가자가 root 권한 획득 및 각종 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 RPC 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="불필요한 RPC 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="불필요한 RPC 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 등록된 RPC 서비스의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
    local command_result="" command_executed="inetd·xinetd의 구형 RPC 설정과 로컬 rpcinfo -p 조회"
    local count file value rpc_output registrations="조회 불가"
    local legacy=0 unknown=0
    if [[ -e /etc/inetd.conf ]]; then
        if count="$(awk '
            /^[[:space:]]*#/ { next }
            $1 ~ /^(rpc[.])?(ttdbserverd?|rex(d|ec)?|rstatd?|rusersd?|sprayd?|rwalld?|rquotad?|cmsd)(\/.*)?$/ { n++ }
            END { print n+0 }
        ' /etc/inetd.conf 2>/dev/null)"; then
            legacy=$count
        else
            unknown=$((unknown + 1))
        fi
    fi

    for file in /etc/xinetd.d/*; do
        [[ -f "$file" ]] || continue
        case "${file##*/}" in
            rex|rexd|rstatd|rusersd|sprayd|rwalld|rquotad|rpc.cmsd|rpc.ttdbserverd) ;;
            *) continue ;;
        esac
        if value="$(awk -F= '{ sub(/#.*/, "") } tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); print tolower($2) }' "$file" 2>/dev/null)"; then
            case "$value" in
                no) legacy=$((legacy + 1)) ;;
                yes) ;;
                *) unknown=$((unknown + 1)) ;;
            esac
        else
            unknown=$((unknown + 1))
        fi
    done
    if rpc_output="$(LC_ALL=C timeout 5 rpcinfo -p 2>/dev/null)"; then
        if ! registrations="$(awk '
            NR == 1 && $1 == "program" && $2 == "vers" && $3 == "proto" && $4 == "port" { header=1; next }
            NF == 0 { next }
            $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ { seen[$1]=1; next }
            { invalid=1 }
            END {
                if (!header || invalid) exit 1
                for (id in seen) n++
                print n+0
            }
        ' <<< "$rpc_output")"; then
            registrations="조회 불가"
        fi
    fi
    command_result="구형 RPC 활성 설정 ${legacy}건, 설정 추가 확인 ${unknown}건, 등록된 RPC 프로그램 종류 ${registrations}"
    if (( legacy > 0 )); then
        inspection_summary="구형 RPC 활성 설정이 발견됐습니다. 실제 기동 상태와 업무상 필요 여부를 확인하세요."
    elif (( unknown == 0 )) && [[ "$registrations" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 설정과 로컬 RPC 등록 정보에서 활성 서비스를 찾지 못했습니다."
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
