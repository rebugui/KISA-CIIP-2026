#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : Unix Server
# @Platform    : HP-UX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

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

# Trusted Mode는 해시를 /tcb/files/auth/<첫 글자>/<계정>의 u_pwd에 저장한다.
# 해시가 보고서에 남지 않도록 종류만 꺼낸다. 호출부의 weak_names와 trusted_unknown을 바꾼다.
audit_trusted_hashes() {
    local base="$1" accounts login name file kind display
    if [[ ! -d "$base" || ! -r "$base" || ! -x "$base" ]]; then
        trusted_unknown+=$'\n'"  - $base: 접근 불가"
        return 0
    fi
    if ! accounts=$(command_exec awk -F: '
        $1 !~ /^[[:space:]]*([#+-]|$)/ { print ($7 ~ /\/(false|nologin|null)$/ ? "0:" : "1:") $1 }
    ' /etc/passwd 2>/dev/null) || [[ -z "$accounts" ]]; then
        trusted_unknown+=$'\n  - 로컬 계정 목록: 조회 불가'
        return 0
    fi
    while IFS=: read -r login name; do
        file="$base/${name:0:1}/$name"
        # 로그인 차단 셸을 쓰는 계정은 저장 파일이 없어도 확인 대상으로 남기지 않는다.
        if [[ "$login" == 0 && ! -e "$file" ]] && ! unix_path_blocked "$file"; then continue; fi
        kind=unread
        if [[ "$name" != */* && -f "$file" ]]; then
            kind=$(command_exec LC_ALL=C awk -F: '
                { for (i=1; i<=NF; i++) if ($i ~ /^[ \t]*u_pwd=/) { hash=$i; sub(/^[ \t]*u_pwd=/, "", hash); found=1 } }
                END {
                    if (!found) print "missing"
                    else {
                        plain=hash
                        sub(/,.*/, "", plain)
                        weak=(hash ~ /^[$](1|md5|2[aby]?)[$,]/ || (length(plain) == 13 && plain ~ /^[.\/0-9A-Za-z]+$/))
                        # 잠금 표시 뒤에 남은 해시는 잠금을 풀면 다시 쓰인다.
                        sub(/^[*]LK[*]/, "", plain)
                        sub(/^[*!]+/, "", plain)
                        if (hash == "" || (hash ~ /^[*!]/ && plain ~ /^(x|NP[*]?)?$/)) print "none"
                        else if (weak) print "weak"
                        else if (plain ~ /^[$][56][$]/) print "strong"
                        else print "unknown"
                    }
                }
            ' "$file" 2>/dev/null) || kind=unread
        fi
        ciip_display_name display "$name ($file)"
        case "$kind" in
            weak) weak_names+="$name " ;;
            none|strong) ;;
            missing) trusted_unknown+=$'\n'"  - $display: u_pwd 값 없음" ;;
            unknown) trusted_unknown+=$'\n'"  - $display: 해시 형식 확인 필요" ;;
            *) trusted_unknown+=$'\n'"  - $display: 조회 불가" ;;
        esac
    done <<< "$accounts"
}

# 진단 수행
diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local newline=$'\n'

    # 진단 로직 구현
    # SHA512 또는更强 알고리즘 확인

    local is_secure=false
    local details=""
    local encrypt_method=""
    local pam_algorithm=""

    # 1) HP-UX: /etc/default/security 확인 (PASSWORD_* 파라미터)
    if [ -f /etc/default/security ]; then
        # HP-UX에서는 CRYPT_* 또는 PASSWORD_ALGORITHM 파라미터 확인
        encrypt_method=$(command_exec awk '/^(PASSWORD_ALGORITHM|CRYPT_ALGORITHM|CRYPT_ALGORITHMS_ALLOW)[[:space:]]*=/ { print; exit }' /etc/default/security 2>/dev/null || true)
        if [ -n "$encrypt_method" ]; then
            details="/etc/default/security: ${encrypt_method}"
        fi
    fi

    # 2) HP-UX PAM 설정 확인 (/etc/pam.d/passwd, /etc/pam.d/login, /etc/pam.d/su)
    local pam_files=(
        "/etc/pam.d/passwd"
        "/etc/pam.d/login"
        "/etc/pam.d/su"
    )

    for pam_file in "${pam_files[@]}"; do
        if [ -f "$pam_file" ]; then
            # HP-UX PAM에서 pam_unix.so 알고리즘 확인
            # SHA512 확인 (우선)
            if command_exec grep -q "^[^#]*pam_unix.so[^#]*sha512" "$pam_file" 2>/dev/null; then
                pam_algorithm="sha512"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            # SHA256 확인 (최소 허용)
            elif command_exec grep -q "^[^#]*pam_unix.so[^#]*sha256" "$pam_file" 2>/dev/null; then
                pam_algorithm="sha256"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            # yescrypt 확인 (더 강력함)
            elif command_exec grep -q "^[^#]*pam_unix.so[^#]*yescrypt" "$pam_file" 2>/dev/null; then
                pam_algorithm="yescrypt"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            fi
        fi
    done || true

    # 3) /etc/default/security의 알고리즘 확인
    if [ "$is_secure" = false ] && [ -n "$encrypt_method" ]; then
        # HP-UX에서 지원하는 안전한 알고리즘 확인
        if echo "$encrypt_method" | grep -qiE "=[[:space:]]*(sha512|sha256|yescrypt)([[:space:],]|$)"; then
            is_secure=true
        fi
    fi

    # 최종 판정
    # CRYPT_DEFAULT가 있으면 새 비밀번호에 쓰는 값이므로 우선한다.
    local crypt_default=""
    if [ -f /etc/default/security ]; then
        crypt_default=$(command_exec awk -F= '/^[[:space:]]*CRYPT_DEFAULT[[:space:]]*=/ { v=$2; sub(/#.*/, "", v); gsub(/[[:space:]]/, "", v); last=v } END { print last }' /etc/default/security 2>/dev/null || true)
    fi
    if [ -n "$crypt_default" ]; then
        details="/etc/default/security: CRYPT_DEFAULT=${crypt_default}"
        case "$crypt_default" in
            5|6) is_secure=true ;;
            *) is_secure=false ;;
        esac
    fi

    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="안전한 비밀번호 암호화 알고리즘 사용됨 (${details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        if [ -z "$details" ]; then
            inspection_summary="비밀번호 암호화 알고리즘 미설정 또는 약한 알고리즘 사용 (MD5, DES 등)"
        else
            inspection_summary="비밀번호 암호화 알고리즘 부적절 (${details})"
        fi
    fi

    local policy_lines pam_lines os_release
    if [[ -f /etc/default/security ]]; then
        policy_lines=$(command_exec grep -E '^[[:space:]]*(PASSWORD_ALGORITHM|CRYPT_)' /etc/default/security 2>/dev/null || {
            if [[ $? == 1 ]]; then echo "설정 없음"; else echo "확인 불가 (조회 실패)"; fi
        })
    else
        policy_lines="파일 없음"
    fi
    # SHA-512는 OS 버전과 PHI(Password Hashing Infrastructure)에 따라 지원이 다르다. 버전만 표시한다.
    os_release=$(command_exec uname -r 2>/dev/null) && [[ -n "$os_release" ]] || os_release="확인 불가"
    command_result="- OS 버전: ${os_release} (PHI 설치 여부는 확인하지 않음)${newline}"
    command_result+="- /etc/default/security: ${policy_lines//$'\n'/$'\n'- 설정: }"
    if [[ -n "$pam_algorithm" ]]; then
        pam_lines=$(command_exec grep "^[^#]*pam_unix.so[^#]*$pam_algorithm" "$pam_file" 2>/dev/null || true)
        command_result+="${newline}- $pam_file: ${pam_lines//$'\n'/$'\n'- PAM: }"
    else
        command_result+="${newline}- PAM 암호화 알고리즘: 식별되지 않음"
    fi
    command_none "/etc/default/security 및 점검 대상 PAM 파일 없음"

    if [ "$is_secure" != true ] && [ -z "${crypt_default:-}" ] && [ -e /etc/default/security ] && [ ! -r /etc/default/security ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/default/security를 읽을 수 없어 비밀번호 암호화 설정을 확인하지 못함"
    fi

    # 가이드: PHI와 shadow password를 사용하지 않으면 취약. Trusted Mode(/tcb)도 /etc/shadow를 쓰지 않는다.
    local no_shadow=false
    if [[ ! -e /etc/shadow && ! -L /etc/shadow ]] && ! unix_path_blocked /etc/shadow; then
        no_shadow=true
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    # 정책을 바꿔도 재설정하지 않은 계정의 해시는 남으므로 저장 값을 확인한다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local hash_file hash_result="" weak_names="" odd_names="" hash_unknown="" trusted_unknown=""
        for hash_file in /etc/shadow /etc/passwd; do
            if [[ ! -e "$hash_file" ]]; then
                [[ "$hash_file" == /etc/shadow && "$no_shadow" == true ]] || hash_unknown="$hash_file"
                continue
            fi
            if [[ ! -r "$hash_file" ]] || ! hash_result=$(command_exec awk -F: '
                /^[#+-]/ { next }
                # 13자 crypt 뒤에는 쉼표와 비밀번호 사용 기간 값이 붙을 수 있다.
                { plain=$2; sub(/,.*/, "", plain) }
                $2 ~ /^[$](1|md5|2[aby]?)[$,]/ || (length(plain) == 13 && plain ~ /^[.\/0-9A-Za-z]+$/) { weak=weak $1 " "; next }
                # 잠금 표시 뒤에 남은 해시는 잠금을 풀면 다시 쓰인다.
                { sub(/^[*]LK[*]/, "", plain); sub(/^[*!]+/, "", plain) }
                plain ~ /^(x|NP[*]?)?$/ || plain ~ /^[$][56][$]/ { next }
                { odd=odd $1 ($2 ~ /^[*!]/ ? "(잠김) " : " ") }
                END { print weak "|" odd }
            ' "$hash_file" 2>/dev/null); then
                hash_unknown="$hash_file"
                continue
            fi
            weak_names+="${hash_result%%|*}"
            odd_names+="${hash_result#*|}"
        done
        if [[ -d /tcb/files/auth ]] || unix_path_blocked /tcb/files/auth; then
            audit_trusted_hashes /tcb/files/auth
        fi
        if [[ -n "$weak_names" ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="취약한 알고리즘(MD5·crypt 등)으로 저장된 계정: ${weak_names% }"
            command_result+="${newline}- 취약한 알고리즘 사용 계정: ${weak_names% }"
            [[ -z "$trusted_unknown" ]] || command_result+="${newline}- 확인하지 못한 저장 해시:$trusted_unknown"
        elif [[ -n "$hash_unknown" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="${hash_unknown}의 저장 해시를 확인하지 못함"
            command_result+="${newline}- 저장 해시: 확인 불가 ($hash_unknown 조회 실패)"
            [[ -z "$odd_names" ]] || command_result+="${newline}- 해시 형식 확인이 필요한 계정: ${odd_names% }"
            [[ -z "$trusted_unknown" ]] || command_result+="${newline}- 확인하지 못한 저장 해시:$trusted_unknown"
        elif [[ -n "$odd_names" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="저장된 비밀번호 해시의 알고리즘을 구분할 수 없는 계정: ${odd_names% }"
            command_result+="${newline}- 해시 형식 확인이 필요한 계정: ${odd_names% }"
            [[ -z "$trusted_unknown" ]] || command_result+="${newline}- 확인하지 못한 저장 해시:$trusted_unknown"
        elif [[ -n "$trusted_unknown" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="Trusted Mode 계정의 저장 해시를 모두 확인하지 못함"
            command_result+="${newline}- 확인하지 못한 저장 해시:$trusted_unknown"
        else
            command_result+="${newline}- 취약한 알고리즘 사용 계정: 발견되지 않음"
        fi
    fi
    if [[ "$no_shadow" == true ]]; then
        command_result+="${newline}- /etc/shadow: 파일 없음"
        [[ ! -d /tcb/files/auth ]] || command_result+=" (Trusted Mode: /tcb/files/auth 있음)"
        if [[ "$diagnosis_result" == VULNERABLE ]]; then
            inspection_summary+=". /etc/shadow도 사용하지 않습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="/etc/shadow를 사용하지 않습니다. 가이드는 shadow password를 사용하지 않는 경우를 취약으로 봅니다."
        fi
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
