#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-51
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : DNS 서비스의 취약한 동적 업데이트 설정 금지
# @Description : allow-update 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-51"
ITEM_NAME="DNS 서비스의 취약한 동적 업데이트 설정 금지"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="DNS 서비스의 동적 업데이트를 비활성화함으로써 신뢰할 수 없는 원본으로부터 업데이트를 받아들이는 위험을 차단하기 위함"
GUIDELINE_THREAT="DNS 서버에서 동적 업데이트를 사용할 경우, 악의적인 사용자에 의해 신뢰할 수 없는 데이터가 받아들여질 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DNS 서비스의 동적 업데이트 기능이 비활성화되었거나, 활성화 시 적절한 접근 통제를 수행하고 있는 경우"
GUIDELINE_CRITERIA_BAD="DNS 서비스의 동적 업데이트 기능이 활성화 중이며 적절한 접근 통제를 수행하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 일반적으로 동적 업데이트 기능이 필요 없으나 확인 필요함"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
# named-checkconf -p -x의 정규화된 최상위 주 영역만 센다. 영역에 선언이 없으면 options의 값을 물려받는다.
open_primary_zones() {
    awk '
        $1 ~ /^(view|include|plugin|catalog-zones|dlz|dyndb|in-view|update-policy)$/ { exit 1 }
        $1 == "options" && depth == 0 { options=1 }
        $1 == "zone" && depth == 0 { zone=1; name=$2; primary=0; open_acl="" }
        zone && depth == 1 && $1 == "type" { primary=($2 ~ /^(primary|master);$/) }
        $1 == "allow-update" {
            if (!(zone || options) || depth != 1 || NF != 2 || $2 != "{") exit 1
            if ((getline) <= 0 || NF != 1 || $1 !~ /^(any|"any"|none|"none");$/) exit 1
            if (zone) open_acl=($1 ~ /^(any|"any");$/)
            else inherited=($1 ~ /^(any|"any");$/)
            if ((getline) <= 0 || NF != 1 || $1 != "};") exit 1
            next
        }
        # "} keys {" 같은 행은 닫고 다시 열어 깊이가 같다.
        /^[[:space:]]*}.*[{][[:space:]]*$/ { next }
        /[{][[:space:]]*$/ { depth++; next }
        /^[[:space:]]*};[[:space:]]*$/ {
            if (--depth < 0) exit 1
            if (!depth) options=0
            if (zone && !depth) {
                if (primary) { zones++; policy[zones]=open_acl; label[zones]=name }
                zone=0
            }
        }
        END {
            if (depth || zone) exit 1
            for (i=1; i<=zones; i++) {
                if (policy[i] == "" ? !inherited : !policy[i]) continue
                count++
                names=names "\n  - " label[i] (policy[i] == "" ? " (options의 allow-update를 물려받음)" : "")
            }
            if (!count) exit 1
            print count "개" names
        }
    '
}

diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 DNS의 영역별 업데이트 정책을 승인된 클라이언트와 인증 키 정책에 대조하세요."
    local command_result=""
    local file config counts
    local -a candidates=(/etc/bind/named.conf /etc/named.conf)
    if [[ -n "${CIIP_BIND_CONFIG:-}" ]]; then
        candidates=()
        if [[ "$CIIP_BIND_CONFIG" == /* && -f "$CIIP_BIND_CONFIG" ]]; then
            candidates+=("$CIIP_BIND_CONFIG")
        else
            command_result="- CIIP_BIND_CONFIG: 읽을 수 있는 절대 파일 경로가 아님"
        fi
    fi
    command_none "점검할 BIND 설정 파일이 없음"
    local service_state service_evidence named_config="" primary=""
    read_linux_service_state dns
    if [[ "$service_state" == running ]]; then
        linux_named_config /etc/bind/named.conf
        if [[ -n "$named_config" && -z "${CIIP_BIND_CONFIG:-}" ]]; then
            candidates=("$named_config")
        fi
    fi
    for file in ${candidates[@]+"${candidates[@]}"}; do
        [[ -f "$file" ]] || continue
        if config="$(command_exec named-checkconf -p -x "$file" 2>/dev/null)"; then
            if [[ -n "$named_config" && "$file" -ef "$named_config" ]] &&
               primary=$(linux_updates_blocked <<< "$config"); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="실행 설정의 모든 주 영역에서 동적 업데이트가 차단되어 있습니다."
                command_result+="- 동적 업데이트 차단 주 영역: ${primary}개 (기본 차단 포함)"$'\n'
            elif [[ -n "$named_config" && "$file" -ef "$named_config" ]] &&
                 primary=$(open_primary_zones <<< "$config"); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="실행 설정의 주 영역에서 모든 대상의 동적 업데이트를 허용합니다."
                command_result+="- 동적 업데이트 전체 허용 주 영역: $primary"$'\n'
            fi
            counts="$(awk '
                /^[[:space:]]*update-policy[[:space:]]/ { policies++ }
                /^[[:space:]]*allow-update[[:space:]]+[{]/ { collecting=1; declarations++; statement="" }
                collecting {
                    statement=statement $0
                    if ($0 ~ /[}][[:space:]]*;/) {
                        gsub(/[[:space:]"]/, "", statement)
                        if (statement == "allow-update{any;};") unrestricted++
                        if (statement == "allow-update{none;};") denied++
                        collecting=0
                    }
                }
                END { printf "%d:%d:%d:%d", declarations, unrestricted, denied, policies }
            ' <<< "$config")"
            if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                command_result+="- ${file} allow-update 선언: ${BASH_REMATCH[1]}건 (전체 허용 ${BASH_REMATCH[2]}건, 전면 차단 ${BASH_REMATCH[3]}건)"$'\n'
                command_result+="- ${file} update-policy 선언: ${BASH_REMATCH[4]}건"$'\n'
            fi
            if grep -qE '^[[:space:]]*allow-new-zones[[:space:]]+yes;' <<< "$config"; then
                command_result+="- ${file} allow-new-zones: 사용 (실행 중 추가한 영역은 rndc로 확인 필요)"$'\n'
            fi
        else
            command_result+="- ${file}: 확인 불가 (named-checkconf 실행 실패)"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- BIND 설정: 기본 경로에서 찾지 못함}"

    command_result+=$'\n'"$service_evidence"
    if [[ "$service_state" == stopped ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="DNS 서비스가 실행 중이 아니어서 동적 업데이트가 동작하지 않습니다."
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
