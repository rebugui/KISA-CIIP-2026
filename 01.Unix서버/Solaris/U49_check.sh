#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-49
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : DNS 보안 버전 패치
# @Description : BIND 버전 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

read_unix_bind_packages() {
    case "$1" in
        AIX)
            command_exec LC_ALL=C lslpp -Lc 2>/dev/null | awk -F: '
                $2 ~ /^(bind[.]rte|bos[.]net[.]tcp[.]bind)$/ &&
                ($4 ~ /^(C|A|COMMITTED|APPLIED)$/ || $5 ~ /^(C|A|COMMITTED|APPLIED)$/) {
                    print $2 "=" $3
                }
            '
            ;;
        HP-UX)
            command_exec LC_ALL=C swlist -l product 2>/dev/null | awk '
                tolower($1) ~ /^bind(v?[0-9][[:alnum:]._-]*)?$/ { print $1 "=" $2 }
            '
            ;;
        Solaris)
            command_exec LC_ALL=C pkg list -H 2>/dev/null | awk '
                $1 ~ /^(service\/)?network\/dns\/bind$/ && $3 ~ /^i/ { print $1 "=" $2 }
            '
            ;;
    esac
}

audit_unix_dns_patch() {
    local platform="$1" packages record version result named_command="" candidate
    local package_count=0
    local version_pattern='^[[:alnum:]][[:alnum:].,+:~_-]*$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버와 공급사 보안 권고, 패치 이력 및 재기동 기록을 대조하세요."
    command_result=""

    if packages=$(read_unix_bind_packages "$platform"); then
        while IFS= read -r record; do
            [[ "$record" == *=* ]] || continue
            version="${record#*=}"
            [[ "$version" =~ $version_pattern ]] || continue
            package_count=$((package_count + 1))
            command_result+="- ${record%%=*}: ${version}"$'\n'
        done <<< "$packages"
        command_result+="- 확인한 공급사 BIND 패키지: ${package_count}건"$'\n'
    elif ! command -v pkg >/dev/null 2>&1; then
        command_result+="- pkg: 명령 없음"$'\n'
    else
        command_result+="- 공급사 BIND 패키지: 조회 불가"$'\n'
    fi

    if ! named_command=$(command -v named); then
        for candidate in /usr/sbin/named /usr/local/sbin/named /opt/freeware/sbin/named; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                named_command="$candidate"
                break
            fi
        done
    fi
    if [[ -n "$named_command" ]] &&
       result=$(command_exec LC_ALL=C "$named_command" -v 2>/dev/null | awk '$1 == "BIND" { print $2 }') &&
       [[ "$result" =~ ^[0-9][0-9A-Za-z.+:~_-]*$ ]]; then
        command_result+="- named: ${result}"$'\n'
    elif [[ -z "$named_command" ]]; then
        command_result+="- named: 명령 없음"$'\n'
    else
        command_result+="- named 바이너리 버전: 조회 불가"$'\n'
    fi

    if result=$(count_unix_daemons 'named|named[0-9]+'); then
        command_result+="- 실행 중인 named: ${result}개"$'\n'
    else
        command_result+="- named 실행 목록: 조회 불가"$'\n'
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C lssrc -s named 2>/dev/null | awk '
                $1 == "named" && $NF ~ /^(active|inoperative)$/ { print $NF }
            ') && [[ "$result" == active || "$result" == inoperative ]]; then
                command_result+="- named SRC: ${result}"$'\n'
            else
                command_result+="- named SRC: 조회 불가"$'\n'
            fi
            ;;
        Solaris)
            if result=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/dns\/server(:|$)/ && $1 ~ /^(online|degraded)$/ { active++ }
                END { if (!seen) exit 1; print active+0 }
            '); then
                command_result+="- DNS 서버 SMF 활성 상태: ${result}건"$'\n'
            elif ! command -v svcs >/dev/null 2>&1; then
                command_result+="- svcs: 명령 없음"$'\n'
            else
                command_result+="- DNS 서버 SMF: 조회 불가"$'\n'
            fi
            ;;
    esac
    command_result="${command_result%$'\n'}"
}




ITEM_ID="U-49"
ITEM_NAME="DNS 보안 버전 패치"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="취약점이 발표되지 않은 BIND 버전을 사용하여 시스템 보안성을 높이기 위함"
GUIDELINE_THREAT="취약점이 내포된 BIND 버전을 사용할 경우, DoS 공격, 버퍼 오버 플로우(Buffer Overflow) 및 DNS 서버 원격 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주기적으로 패치를 관리하는 경우"
GUIDELINE_CRITERIA_BAD="주기적으로 패치를 관리하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 패치 관리 정책 수립 및 주기적으로 패치 적용 설정 ※ DNS 서비스의 경우 대부분의 버전에서 취약점이 보고되고 있으므로 OS 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수리 후 적용"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_dns_patch Solaris
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris dns /etc
    apply_unix_service_state DNS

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
