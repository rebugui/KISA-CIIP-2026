#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-45
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 메일 서비스 버전 점검
# @Description : Sendmail/Postfix 버전 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

read_unix_mail_packages() {
    case "$1" in
        AIX)
            command_exec LC_ALL=C lslpp -Lc bos.net.tcp.sendmail 2>/dev/null | awk -F: '
                $2 == "bos.net.tcp.sendmail" && ($4 ~ /^(C|A|COMMITTED|APPLIED)$/ ||
                    $5 ~ /^(C|A|COMMITTED|APPLIED)$/) { print $2 "=" $3 }
            '
            ;;
        HP-UX)
            command_exec LC_ALL=C swlist -l product 2>/dev/null | awk '
                tolower($1) ~ /^(sendmail|postfix|exim)(-[[:alnum:]_.-]+)?$/ { print $1 "=" $2 }
            '
            ;;
        Solaris)
            command_exec LC_ALL=C pkg list -H service/network/smtp/sendmail 2>/dev/null | awk '
                $1 == "service/network/smtp/sendmail" && $3 ~ /^i/ { print $1 "=" $2 }
            '
            ;;
    esac
}

audit_unix_mail_versions() {
    local platform="$1" packages record name version result service
    local approved="${CIIP_UNIX_APPROVED_MTA_VERSIONS:-}" approval=""
    local installed=0 compared=0 unmatched=0
    local version_pattern='^[[:alnum:]][[:alnum:].,+:~_-]*$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 메일 서버의 패키지와 패치 수준을 벤더 권고 및 기관 승인 목록과 대조하세요."
    command_result=""
    local tool
    for tool in pkg postconf exim sendmail svcs; do
        command -v "$tool" >/dev/null 2>&1 || command_result+="- ${tool}: 명령 없음"$'\n'
    done

    if ! { [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       approval=$(command_exec LC_ALL=C awk '
           /^[[:space:]]*$/ { next }
           /^(AIX|HP-UX|Solaris):[A-Za-z0-9.\/_-]+=[A-Za-z0-9][A-Za-z0-9.,+:~_-]*$/ { valid++; print; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"); }; then
        approval=""
    fi

    if packages=$(read_unix_mail_packages "$platform"); then
        while IFS= read -r record; do
            [[ "$record" == *=* ]] || continue
            name="${record%%=*}"
            version="${record#*=}"
            [[ "$version" =~ $version_pattern ]] || continue
            installed=$((installed + 1))
            command_result+="- ${name}: ${version}"$'\n'
            if [[ -n "$approval" ]] && result=$(LC_ALL=C awk -F= -v key="$platform:$name" -v version="$version" '
                $1 == key { found=1; if ($2 == version) match_found=1 }
                END {
                    if (!found) exit 1
                    print match_found ? "match" : "mismatch"
                }
            ' <<< "$approval"); then
                compared=$((compared + 1))
                [[ "$result" == match ]] || unmatched=$((unmatched + 1))
            fi
        done <<< "$packages"
    else
        command_result+="- 공급사 패키지: 조회 불가"$'\n'
    fi

    if result=$(command_exec LC_ALL=C postconf -h mail_version 2>/dev/null) && [[ "$result" =~ $version_pattern ]]; then
        command_result+="- Postfix: ${result}"$'\n'
    fi
    if result=$(command_exec LC_ALL=C exim -bV 2>/dev/null | awk '$1 == "Exim" && $2 == "version" { print $3 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="- Exim: ${result}"$'\n'
    fi
    if result=$(command_exec LC_ALL=C sendmail -d0.1 -bt </dev/null 2>/dev/null | awk '$1 == "Version" { print $2 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="- Sendmail: ${result}"$'\n'
    fi

    if result=$(count_unix_daemons 'sendmail|exim|exim4|postfix'); then
        command_result+="- 식별한 메일 데몬: ${result}개"$'\n'
    else
        command_result+="- 메일 데몬: 조회 불가"$'\n'
    fi
    case "$platform" in
        AIX)
            if service=$(command_exec LC_ALL=C lssrc -s sendmail 2>/dev/null | awk '
                $1 == "sendmail" && $NF ~ /^(active|inoperative)$/ { print $NF }
            ') && [[ -n "$service" ]]; then
                command_result+="- Sendmail SRC: ${service}"$'\n'
            else
                command_result+="- Sendmail SRC: 조회 불가"$'\n'
            fi
            ;;
        Solaris)
            if service=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/smtp(:|\/)/ && $1 ~ /^(online|degraded)$/ { running++ }
                END { if (!seen) exit 1; print running+0 }
            '); then
                command_result+="- SMTP SMF 활성 상태: ${service}건"$'\n'
            else
                command_result+="- SMTP SMF: 조회 불가"$'\n'
            fi
            ;;
    esac

    command_result+="- 확인한 패키지: ${installed}개"$'\n'
    command_result+="- 승인 목록에서 대조한 패키지: ${compared}개"$'\n'
    command_result+="- 불일치: ${unmatched}개"
    if (( unmatched > 0 )); then
        inspection_summary="설치 버전이 기관 승인 목록의 버전과 다릅니다. 설치 버전이 최신 보안 패치 수준인지 확인하세요."
    fi
}




ITEM_ID="U-45"
ITEM_NAME="메일 서비스 버전 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="메일 서비스 사용 목적 검토 및 취약점이 없는 버전의 사용 유무 점검으로 최적화된 메일 서비스의 운영하기 위함"
GUIDELINE_THREAT="취약점이 발견된 메일 버전의 경우 버퍼 오버 플로우(Buffer Overflow) 공격에 의한 시스템 권한 획득 및 주요 정보 노출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="메일 서비스 버전이 최신 버전인 경우"
GUIDELINE_CRITERIA_BAD="메일 서비스 버전이 최신 버전이 아닌 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 패치 관리 정책을 수립하여 주기적으로 패치 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_mail_versions Solaris
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris smtp /etc
    apply_unix_service_state SMTP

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
