#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : 안전한 비밀번호 암호화 알고리즘 사용
# @Description : SHA512 또는更强 알고리즘 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-13"
ITEM_NAME="안전한 비밀번호 암호화 알고리즘 사용"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 비밀번호 암호화 알고리즘을 사용하여 사용자 계정 정보를 보호하기 위함"
GUIDELINE_THREAT="취약한 비밀번호 암호화 알고리즘을 사용할 경우, 노출된 계정에 대해 비인가자가 암호 복호화 공격을 통해 비밀번호를 획득할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="취약한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_REMEDIATION="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    local policy="${CIIP_SOLARIS_CRYPT_POLICY_FILE:-/etc/security/policy.conf}"
    local service="svc:/system/account-policy:default"
    local source="$policy" state="" stencil="" settings="" default="" allowed=""
    local result="MANUAL" status="수동진단" evidence=""
    local summary="기본 비밀번호 암호화 알고리즘 및 허용 목록을 확인하세요." other_allowed=""

    command_none "조회할 SMF 명령과 읽을 수 있는 암호화 정책 파일 없음"
    if [[ -z "${CIIP_SOLARIS_CRYPT_POLICY_FILE:-}" ]] && command -v svcs >/dev/null 2>&1; then
        state=$(command_exec svcs -H -o state "$service" 2>/dev/null || true)
    fi
    if [[ -z "$state" || "$state" == disabled ]]; then
        source="$policy"
    elif [[ "$state" == online ]]; then
        stencil=$(command_exec svcprop -p config/etc_default_passwd/disabled "$service" 2>/dev/null || true)
        if [[ "$stencil" != true ]]; then
            source=SMF
        fi
    else
        source=SMF
    fi

    if [[ "$source" == SMF ]]; then
        if [[ "$stencil" == false ]]; then
            default=$(command_exec svcprop -p password/crypt/default "$service" 2>/dev/null || true)
            allowed=$(command_exec svcprop -p password/crypt/algorithms_allow "$service" 2>/dev/null || true)
        fi
    elif [[ -f "$policy" && -r "$policy" ]] &&
        settings=$(command_exec LC_ALL=C awk '
            /^[[:blank:]]*CRYPT_(DEFAULT|ALGORITHMS_ALLOW)[[:blank:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:blank:]]/, "", key)
                if (key in seen) invalid=1
                seen[key]=1
                sub(/^[^=]*=[[:blank:]]*/, "")
                sub(/[[:blank:]]*#.*/, "")
                sub(/[[:blank:]]*$/, "")
                if (key == "CRYPT_DEFAULT") default_algorithm=$0
                else allowed=$0
            }
            END { if (invalid) exit 1; print default_algorithm "|" allowed }
        ' "$policy"); then
        IFS='|' read -r default allowed <<< "$settings"
    fi

    if [[ "$default" =~ ^[A-Za-z0-9_]+$ ]]; then
        evidence="- 기본 알고리즘: ${default}"$'\n'"- 허용 목록: ${allowed:-확인 불가}"
        case "$default" in
            1|md5|__unix__|2a|2b|2y)
                result="VULNERABLE"
                status="취약"
                summary="기본 암호화 알고리즘이 SHA-2 이상 기준에 미달합니다."
                ;;
            5|6|sha256|sha512|yescrypt)
                allowed=${allowed//[[:blank:],]/ }
                local token valid=true
                local -a algorithms=()
                read -r -a algorithms <<< "$allowed"
                for token in ${algorithms[@]+"${algorithms[@]}"}; do
                    case "$token" in
                        5|6|sha256|sha512|yescrypt) ;;
                        *[!A-Za-z0-9_]*) valid=false ;;
                        *) other_allowed+="${other_allowed:+, }$token" ;;
                    esac
                done
                if [[ "$valid" == true ]] && (( ${#algorithms[@]} )); then
                    # 가이드는 CRYPT_DEFAULT와 저장 해시를 본다. 허용 목록에 다른 알고리즘이 남아 있으면 저장 해시로 판정한다.
                    result="GOOD"
                    status="양호"
                    summary="기본 및 허용 비밀번호 암호화 알고리즘이 SHA-2 이상 기준에 부합합니다."
                    [[ -z "$other_allowed" ]] ||
                        summary="기본 알고리즘과 저장된 비밀번호 해시가 SHA-2 이상 기준에 부합합니다. 허용 목록에는 다른 알고리즘($other_allowed)도 남아 있습니다."
                else
                    summary="기본 알고리즘은 기준에 부합합니다. 허용된 나머지 알고리즘과 기존 계정의 적용 상태를 확인하세요."
                fi
                ;;
        esac
    fi

    if [[ "$result" == GOOD && -n "${CIIP_SOLARIS_CRYPT_POLICY_FILE:-}" ]]; then
        result="MANUAL"
        status="수동진단"
        summary="환경변수로 지정한 대체 파일을 읽었습니다($policy). 실제 시스템 설정을 확인하세요."
    fi
    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        evidence="- 기본 알고리즘·허용 목록: 유효값 확인 불가"
    fi
    # 정책을 바꿔도 재설정하지 않은 계정의 해시는 남으므로 저장 값을 확인한다.
    if [[ "$result" != VULNERABLE ]]; then
        local hash_file hash_result="" weak_names="" hash_unknown="" odd_names="" locked_names=""
        for hash_file in /etc/shadow /etc/passwd; do
            if [[ ! -e "$hash_file" ]]; then
                [[ "$hash_file" == /etc/passwd || -n "$other_allowed" ]] && hash_unknown="$hash_file"
                continue
            fi
            if [[ ! -r "$hash_file" ]] || ! hash_result=$(command_exec awk -F: -v check_locked="${other_allowed:+1}" '
                /^[#+-]/ { next }
                # *LK*나 *, ! 뒤에 남은 해시는 잠금을 풀면 다시 쓰인다.
                check_locked && $2 ~ /^[*!]./ {
                    hash=$2
                    sub(/^[*]LK[*]/, "", hash)
                    sub(/^[*!]+/, "", hash)
                    if (hash != "" && hash !~ /^(,|x$|NP[*]?$|UP$|NL$)/ && hash !~ /^[$](5|6|sha256|sha512|y)[$,]/) locked=locked $1 " "
                    next
                }
                $2 ~ /^[$](1|md5|2[aby]?)[$,]/ || (length($2) == 13 && $2 ~ /^[.\/0-9A-Za-z]+$/) { weak=weak $1 " "; next }
                # 잠긴 계정과 비밀번호가 없는 계정에는 저장 해시가 없다.
                $2 == "" || $2 ~ /^([*!]|x$|NP$|UP$|NL$)/ || $2 ~ /^[$](5|6|sha256|sha512|y)[$,]/ { next }
                { odd=odd $1 " " }
                END { print weak "|" odd "|" locked }
            ' "$hash_file" 2>/dev/null); then
                hash_unknown="$hash_file"
                continue
            fi
            weak_names+="${hash_result%%|*}"
            hash_result="${hash_result#*|}"
            odd_names+="${hash_result%%|*}"
            locked_names+="${hash_result#*|}"
        done
        if [[ -n "$weak_names" ]]; then
            result="VULNERABLE"
            status="취약"
            summary="취약한 알고리즘(MD5·crypt 등)으로 저장된 계정: ${weak_names% }"
            evidence+=$'\n'"- 취약한 알고리즘 사용 계정: ${weak_names% }"
        elif [[ -n "$hash_unknown" ]]; then
            [[ "$result" == MANUAL ]] || summary="${hash_unknown}의 저장 해시를 확인하지 못함"
            result="MANUAL"
            status="수동진단"
            evidence+=$'\n'"- $hash_unknown 저장 해시: 확인 불가"
        elif [[ -n "$odd_names" ]]; then
            [[ "$result" == MANUAL ]] || summary="저장된 비밀번호 해시의 알고리즘을 구분할 수 없는 계정: ${odd_names% }"
            result="MANUAL"
            status="수동진단"
            evidence+=$'\n'"- 해시 형식 확인이 필요한 계정: ${odd_names% }"
        elif [[ -n "$locked_names" ]]; then
            [[ "$result" == MANUAL ]] || summary="잠긴 계정에 SHA-2 이상으로 확인되지 않은 해시가 남아 있음: ${locked_names% }"
            result="MANUAL"
            status="수동진단"
            evidence+=$'\n'"- 해시 확인이 필요한 잠긴 계정: ${locked_names% }"
        elif [[ ! -e /etc/shadow ]]; then
            evidence+=$'\n'"- /etc/shadow: 파일 없음 (저장 해시 미확인)"
        else
            evidence+=$'\n'"- 취약한 알고리즘 사용 계정: 발견되지 않음"
        fi
    fi

    evidence+=$'\n'"- 확인 범위: $source"
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
