#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================


set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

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
    # AIX는 /etc/security/user 파일에서 비밀번호 정책 확인
    # 확인 항목: minlen, minalpha, minother, minspecialchar, maxage

    local is_secure=false
    local config_details=""
    local has_policy=false
    local complexity_ok=false
    local age_ok=false

    local newline=$'\n'

    # ============================================================================
    # 1) /etc/security/user 파일 확인
    # ============================================================================
    local security_user_file="/etc/security/user"
    local value_unknown=false

    if [ -f "$security_user_file" ]; then
        # Raw output 저장 (root 섹션 추출)
        command_exec awk '/^root:/,/^$/ {print}' "$security_user_file" >/dev/null 2>&1 || :
        command_result="- 점검 대상: $security_user_file (root 적용 값, default와 계정별 구획)"

        # 각 설정값 추출 (root 계정 기준)
        # root 구획의 값을 우선하고, 없으면 default 구획의 값을 적용한다.
        local effective="" key=""
        local minlen="" minalpha="" minother="" minspecialchar="" maxage=""
        for key in minlen minalpha minother minspecialchar maxage; do
            effective=$(command_exec awk -v key="$key" '
                /^[[:space:]]*([*#]|$)/ { next }
                /^[^[:space:]=]+:/ { stanza=$1; sub(/:.*/, "", stanza); next }
                $0 ~ ("^[[:space:]]*" key "([[:space:]=]|$)") {
                    value=$0
                    if (!sub("^[[:space:]]*" key "[[:space:]]*=[[:space:]]*", "", value)) value="해석 불가"
                    sub(/[[:space:]]+$/, "", value)
                    if (value == "") value="빈 값"
                    if (stanza == "root") own=value
                    else if (stanza == "default") base=value
                }
                END { print (own != "" ? own : base) }
            ' "$security_user_file" 2>/dev/null) && command_result+="${newline}- root $key: ${effective:-설정 없음}" ||
                { value_unknown=true; command_result+="${newline}- root $key: 조회 불가"; }
            [[ -z "$effective" || "$effective" =~ ^[0-9]+$ ]] || { value_unknown=true; effective=""; }
            case "$key" in
                minlen) minlen="$effective" ;;
                minalpha) minalpha="$effective" ;;
                minother) minother="$effective" ;;
                minspecialchar) minspecialchar="$effective" ;;
                maxage) maxage="$effective" ;;
            esac
        done
        config_details="[AIX /etc/security/user] root 유효값: "
        config_details="${config_details}minlen=${minlen:-설정 없음}, "
        config_details="${config_details}minalpha=${minalpha:-설정 없음}, "
        config_details="${config_details}minother=${minother:-설정 없음}, "
        config_details="${config_details}minspecialchar=${minspecialchar:-설정 없음}, "
        config_details="${config_details}maxage=${maxage:-설정 없음}"

        command_result+="${newline}- root 비교 기준: minlen 8 이상, minalpha·minother 각각 1 이상, maxage 1~12주 (이 네 값은 미설정 시 비교에만 0 사용)"
        minlen=${minlen:-0}
        minalpha=${minalpha:-0}
        minother=${minother:-0}
        maxage=${maxage:-0}

        # 판정: minlen >= 8, minalpha >= 1, minother >= 1, maxage <= 90
        local minlen_ok=false
        local minalpha_ok=false
        local minother_ok=false
        local maxage_ok=false

        # 설정이 하나라도 있는지 확인
        if command_exec grep -E '^[[:space:]]*(minlen|minalpha|minother|minspecialchar|maxage)[[:space:]]*=' "$security_user_file" >/dev/null 2>&1; then
            has_policy=true
        fi

        # minlen 검증: 8자 이상
        if [ "$minlen" -ge 8 ]; then
            minlen_ok=true
        fi

        # minalpha 검증: 1자 이상 (영문자)
        if [ "$minalpha" -ge 1 ]; then
            minalpha_ok=true
        fi

        # minother 검증: 1자 이상 (숫자+특수문자)
        if [ "$minother" -ge 1 ]; then
            minother_ok=true
        fi

        # maxage 검증: 90일 이하 (0이면 무제한이므로 취약)
        if [ "$maxage" -gt 0 ] && [ "$maxage" -le 12 ]; then
            maxage_ok=true
        fi

        # 복잡성: minlen, minalpha, minother 모두 충족
        if [ "$minlen_ok" = true ] && [ "$minalpha_ok" = true ] && [ "$minother_ok" = true ]; then
            complexity_ok=true
        fi

        # 사용 기간: maxage 설정 확인
        if [ "$maxage_ok" = true ]; then
            age_ok=true
        fi
    else
        config_details="[AIX /etc/security/user] 파일 없음"
        # 원본 ls -l 출력 저장 (파일 존재 여부 확인)
        command_exec ls -l "$security_user_file" >/dev/null 2>&1 || :
        command_result="- $security_user_file: 일반 파일을 확인하지 못함"
        has_policy=false
    fi

    # ============================================================================
    # 최종 판정
    # ============================================================================
    # 복잡성 설정과 사용 기간 설정 모두 확인되어야 양호
    if [ "$complexity_ok" = true ] && [ "$age_ok" = true ]; then
        is_secure=true
    fi

    # default·개별 구획: 적힌 값이 기준 미달이면 1(위반), default에 값이 없으면 2(확인 필요)
    local stanza_state=0 stanza_details=""
    if [ -f "$security_user_file" ]; then
        stanza_details=$(command_exec awk '
            function record(reason) {
                detail[++count] = "- " FILENAME " " stanza " 구획: " $0
                kind[count] = reason
            }
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=]+:/ { stanza=$1; sub(/:.*/, "", stanza); next }
            /^[[:space:]]*(minlen|minalpha|minother|minspecialchar|maxage|minage|histsize|histexpire)([[:space:]=]|$)/ {
                key=$1; sub(/=.*/, "", key)
                value=$0
                valid=sub("^[[:space:]]*" key "[[:space:]]*=[[:space:]]*", "", value)
                sub(/[[:space:]]+$/, "", value)
                if (!valid || value !~ /^[0-9]+$/ || stanza == "") {
                    unknown=1; record("형식 확인 필요")
                    if (key == "histexpire") expire=1
                    next
                }
                if (key == "histexpire") { if (value+0 > 0) expire=1; next }
                if ((key == "minlen" && value+0 < 8) || (key ~ /^min(alpha|other|specialchar)$/ && value+0 < 1) || (key == "maxage" && (value+0 < 1 || value+0 > 12)) || (key == "minage" && value+0 < 1)) { failed=1; record("기준 미달") }
                else if (key == "histsize" && value+0 < 4) { low_history=1; record("history") }
                if (stanza == "default") seen[key]=1
            }
            END {
                for (i=1; i<=count; i++) {
                    if (kind[i] == "history") kind[i] = (expire ? "histexpire 적용 확인 필요" : "기준 미달")
                    print detail[i] " (" kind[i] ")"
                }
                if (low_history && !expire) failed=1
                if (failed) exit 1
                if (unknown || low_history) exit 3
                if (!(seen["minlen"] && seen["minalpha"] && seen["minother"] && seen["minspecialchar"] && seen["maxage"] && seen["minage"] && seen["histsize"])) exit 2
            }
        ' "$security_user_file" 2>/dev/null) || stanza_state=$?
    fi

    if [ "$has_policy" = false ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 관리 정책 미설정 (/etc/security/user 설정 없음)"
    elif [ "$is_secure" = true ] && [ "$stanza_state" = 1 ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="default 또는 개별 계정 구획에 기준에 미달하는 비밀번호 정책 값이 있음"
    elif [ "$is_secure" = true ] && [ "$stanza_state" != 0 ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="default 구획에 없는 정책 값(길이·문자 종류·특수문자·최소/최대 사용 기간·histsize)이 있어 적용값 확인 필요"
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책이 적절하게 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 관리 정책이 부적절하게 설정됨 (${config_details})"
    fi

    command_exec awk '/^root:/,/^$/ {print}' "$security_user_file" >/dev/null 2>&1 || :
    if [[ -f "$security_user_file" && -r "$security_user_file" ]]; then
        case "$stanza_state" in
            0) command_result+="${newline}- 계정별 정책: 기준 미달 값 미식별" ;;
            1) command_result+="${newline}- 계정별 정책: 기준 미달 값 있음" ;;
            2) command_result+="${newline}- 계정별 정책: 기본값 또는 조회 상태 확인 필요" ;;
            *) command_result+="${newline}- 계정별 정책: 적용 범위 확인 필요" ;;
        esac
        if [[ -n "$stanza_details" ]]; then
            command_result+="${newline}${stanza_details}"
        fi
    fi

    #echo ""
    #echo "진단 결과: ${status}"
    #echo "판정: ${diagnosis_result}"
    #echo "설명: ${inspection_summary}"
    #echo ""

    if [ ! -f "$security_user_file" ] || [ ! -r "$security_user_file" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/security/user가 없거나 읽을 수 없어 비밀번호 정책을 확인하지 못함"
    elif [ "$stanza_state" != 1 ] && { [ "$value_unknown" = true ] || [ "$stanza_state" = 3 ]; }; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/security/user의 정책 값을 해석할 수 없거나 histexpire 적용 범위 확인 필요"
    elif [ "$stanza_state" = 1 ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="default 또는 개별 계정 구획에 기준에 미달하는 비밀번호 정책 값이 있음"
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_file complexity "$security_user_file" "문자 종류 제한"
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
