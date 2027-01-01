#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : Unix Server
# @Platform    : AIX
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


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""

    # 진단 로직 구현
    # AIX: /etc/security/user에서 password_algorithm 확인
    # AIX는 LPA (Loadable Password Algorithm) 사용

    local is_secure=false
    local details=""
    local pwd_algorithm=""
    local pwd_attribute=""

    # 1) /etc/security/user 확인 (AIX 사용자 보안 설정)
    command_none "/etc/security에서 조회할 비밀번호 설정 및 저장 파일 없음"
    if [ -f /etc/security/user ]; then
        # password_algorithm 확인 (AIX 6.1+)
        pwd_algorithm=$(command_exec grep "^password_algorithm" /etc/security/user 2>/dev/null | grep -v "^#" | head -1 | awk '{print $3}' || true)

        # 기본값 확인 (default 스탠자에서)
        if [ -z "$pwd_algorithm" ]; then
            pwd_algorithm=$(command_exec awk '/^[^ \t:]+:/ { d=($1 == "default:"); next } d && $1 == "password_algorithm" && $2 == "=" { print $3; exit }' /etc/security/user 2>/dev/null || true)
        fi

        if [ -n "$pwd_algorithm" ]; then
            details="/etc/security/user password_algorithm: ${pwd_algorithm}"
        fi
    fi

    # 2) AIX에서 지원하는 안전한 알고리즘 확인
    # AIX는 ssha256, ssha512, sha256, sha512 등 지원
    local secure_algorithms=("ssha512" "ssha256" "sha512" "sha256")

    if [ -n "$pwd_algorithm" ]; then
        # 대소문자 구분 없이 비교
        local pwd_lower=$(echo "$pwd_algorithm" | tr '[:upper:]' '[:lower:]')
        for algo in "${secure_algorithms[@]}"; do
            if [ "$pwd_lower" = "$algo" ]; then
                is_secure=true
                break
            fi
        done
    fi

    local policy_secure="$is_secure"
    # 3) /etc/security/passwd에서 실제 암호화 방식 확인 (선택적)
    # 실제 해시 값이 어떤 알고리즘인지 확인
    if [ -f /etc/security/passwd ]; then
        # root 계정의 암호 해시 확인
        local root_hash=""
        root_hash=$(command_exec awk '
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=:]+:/ { r=($1 == "root:"); next }
            r && /^[[:space:]]*password[[:space:]]*=/ {
                sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]+$/, "")
                print; exit
            }
        ' /etc/security/passwd 2>/dev/null) || root_hash=""
        if [ -n "$root_hash" ]; then
            # AIX 해시 형식: {SSHA512}..., {SSHA256}...
            if echo "$root_hash" | grep -qiE '^\{SSHA(512|256)\}'; then
                if [ -z "$details" ]; then
                    details="실제 비밀번호 암호화: SSHA (강력함)"
                fi
                is_secure=true
            elif echo "$root_hash" | grep -qiE '^\{SHA(512|256)\}'; then
                if [ -z "$details" ]; then
                    details="실제 비밀번호 암호화: SHA (안전함)"
                fi
                is_secure=true
            fi
        fi
    fi

    # 4) 기본값 확인 (설정 파일에 명시되지 않은 경우)
    if [ -z "$pwd_algorithm" ] && [ "$is_secure" = false ]; then
        # AIX 기본값이 버전마다 다름 (구형 AIX 5.x는 DES 사용 가능)
        # 명시적 설정이 없으면 취약으로 처리
        details="password_algorithm 미설정 (명시적 설정 필요)"
        is_secure=false
    fi

    # 최종 판정
    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="안전한 비밀번호 암호화 알고리즘 사용됨 (${details})"
        command_result="- ${details}"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        if [ -z "$details" ]; then
            inspection_summary="비밀번호 암호화 알고리즘 미설정 또는 약한 알고리즘 사용"
            command_exec grep 'password_algorithm' /etc/security/user >/dev/null 2>&1 || true
            command_exec lsuser -a registry root >/dev/null 2>&1 || true
            command_result="- 비밀번호 암호화: 미설정 또는 약한 알고리즘 사용"
        else
            inspection_summary="비밀번호 암호화 알고리즘 부적절 (${details})"
            command_result="- ${details/password_algorithm 미설정/password_algorithm: 미설정}"
        fi
    fi

    # echo ""
    # echo "진단 결과: ${status}"
    # echo "판정: ${diagnosis_result}"
    # echo "설명: ${inspection_summary}"
    # echo ""

    # 알려진 약한 알고리즘만 취약으로 정하고, 모르는 {이름}은 확인 대상으로 둔다.
    local weak_accounts="" unknown_accounts="" stored=""
    if [ -r /etc/security/passwd ]; then
        stored=$(command_exec awk '
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=:]+:/ { user=$1; sub(/:.*/, "", user); next }
            /^[[:space:]]*password([[:space:]=]|$)/ {
                value=$0
                valid=sub(/^[[:space:]]*password[[:space:]]*=[[:space:]]*/, "", value)
                sub(/[[:space:]]+$/, "", value)
                name=tolower(value)
                if (user == "") unknown=unknown "(구획 미확인) "
                else if (!valid || value ~ /[[:space:]]/) unknown=unknown user " "
                else if (name ~ /^[{](smd5|ssha1|sblowfish)[}]/ || (length(value) == 13 && value ~ /^[.\/0-9A-Za-z]+$/)) weak=weak user " "
                else if (name ~ /^[{]/ && name !~ /^[{]s?sha(256|512)[}]/) {
                    sub(/[}].*/, "}", name)
                    unknown=unknown user name " "
                }
            }
            END { print weak "|" unknown }
        ' /etc/security/passwd 2>/dev/null) || stored="|저장소 조회 실패"
        weak_accounts="${stored%%|*}"
        unknown_accounts="${stored#*|}"
    fi
    if [ -n "$weak_accounts" ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="취약한 알고리즘(MD5·SHA-1·Blowfish·crypt)으로 저장된 계정: ${weak_accounts% }"
        command_result="- ${inspection_summary}"
    elif { [ ! -r /etc/security/user ] || [ ! -r /etc/security/passwd ]; } && { [ -z "$pwd_algorithm" ] || [ "$is_secure" = true ]; }; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/security의 비밀번호 설정 또는 저장 해시를 읽을 수 없어 확인하지 못함"
        command_result="- 비밀번호 설정 또는 저장 해시: 확인 불가"
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    # AIX가 새 비밀번호에 실제로 쓰는 알고리즘은 /etc/security/login.cfg usw 구획의 pwd_algorithm이다.
    if [ -e /etc/security/login.cfg ] && [ -z "$weak_accounts" ]; then
        local usw_algorithm=""
        if [ ! -r /etc/security/login.cfg ] || ! usw_algorithm=$(command_exec awk '
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=:]+:/ { usw=($1 == "usw:"); next }
            usw && /^[[:space:]]*pwd_algorithm([[:space:]=]|$)/ {
                valid=sub(/^[[:space:]]*pwd_algorithm[[:space:]]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                if (!valid || $0 ~ /[[:space:]]/) print "해석 불가"
                else print tolower($0)
                exit
            }
        ' /etc/security/login.cfg 2>/dev/null); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/security/login.cfg를 읽을 수 없어 암호화 알고리즘을 확인하지 못함"
            command_result="- /etc/security/login.cfg usw pwd_algorithm: 확인 불가"
        else
            command_result="- /etc/security/login.cfg usw pwd_algorithm: ${usw_algorithm:-미설정(crypt)}"
            case "$usw_algorithm" in
                ssha256|ssha512|sha256|sha512)
                    if [ -r /etc/security/passwd ]; then
                        diagnosis_result="GOOD"
                        status="양호"
                        inspection_summary="안전한 비밀번호 암호화 알고리즘 사용됨 (pwd_algorithm: ${usw_algorithm})"
                    else
                        diagnosis_result="MANUAL"
                        status="수동진단"
                        inspection_summary="/etc/security/passwd를 읽을 수 없어 저장 해시를 확인하지 못함"
                        command_result+=$'\n- 저장 해시: 확인 불가'
                    fi
                    ;;
                ""|crypt|smd5|ssha1|sblowfish)
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="새 비밀번호에 취약한 알고리즘 사용 (pwd_algorithm: ${usw_algorithm:-미설정, crypt})"
                    ;;
                *)
                    diagnosis_result="MANUAL"
                    status="수동진단"
                    inspection_summary="pwd_algorithm ${usw_algorithm}의 SHA-2 이상 여부 확인 필요"
                    ;;
            esac
        fi
    fi

    # 기존 root 저장값만으로는 새 비밀번호에 적용할 정책을 확인할 수 없다.
    if [[ ! -e /etc/security/login.cfg && "$diagnosis_result" == GOOD && "$policy_secure" == false ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/security/login.cfg가 없어 새 비밀번호의 알고리즘 설정을 확인하지 못했습니다."
        command_result+=$'\n- /etc/security/login.cfg: 파일 없음\n- 새 비밀번호 알고리즘: 확인 불가 (root 저장값만 확인)'
    fi

    if [ -n "$unknown_accounts" ]; then
        if [ "$diagnosis_result" = GOOD ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="저장된 비밀번호 알고리즘의 SHA-2 이상 여부 확인 필요: ${unknown_accounts% }"
        fi
        command_result+=$'\n'"- 알고리즘 확인이 필요한 계정: ${unknown_accounts% }"
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        if [[ -n "$weak_accounts" ]]; then unix_ref_file algorithm /etc/security/login.cfg "신규 암호 정책"; fi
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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
