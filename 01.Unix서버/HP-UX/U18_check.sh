#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-24
# ============================================================================
# [점검 항목 상세]
# @ID          : U-18
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : /etc/shadow 파일 소유자 및 권한 설정
# @Description : HP-UX 패스워드 저장소의 소유자 및 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-18"
ITEM_NAME="/etc/shadow 파일 소유자 및 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="/etc/shadow 파일을 관리자만 제어할 수 있게하여 비인가자들의 임의적인 파일 변조를 방지하기 위함"
GUIDELINE_THREAT="/etc/shadow 파일에 저장된 암호화된 해시 값을 복호화하여(크래킹)비밀번호를 탈취할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/etc/shadow 또는 플랫폼별 패스워드 저장소의 소유자가 root이고 권한이 0400 허용 범위인 경우"
GUIDELINE_CRITERIA_BAD="/etc/shadow 또는 플랫폼별 패스워드 저장소의 소유자가 root가 아니거나 권한이 0400 허용 범위를 벗어난 경우"
GUIDELINE_REMEDIATION="플랫폼별 패스워드 저장소를 확인하고 소유자와 권한을 가이드 기준에 맞게 조정"

# ============================================================================
# 진단 함수
# ============================================================================

# Trusted Mode: /tcb/files/auth/<문자>/<계정> 파일의 소유자·권한만 조회한다(내용은 읽지 않음).
# diagnose의 diagnosis_result·status·inspection_summary·command_result를 갱신한다.
audit_trusted_store() {
    local base="$1" dir file metadata access links owner rest
    local checked=0 bad=0 unknown=0 bad_list="" display
    local restore
    restore="$(shopt -p nullglob dotglob || true)"
    shopt -s nullglob dotglob

    if [[ -r "$base" && -x "$base" ]]; then
        for dir in "$base" "$base"/*; do
            [[ "$dir" != "$base/system" ]] || continue
            # 디렉터리에는 0400 기준을 적용하지 않고, 파일 교체가 가능한 상태만 확인 대상으로 남긴다.
            metadata="$(command_value LC_ALL=C ls -ldn "$dir" 2>/dev/null)" || metadata=""
            access="" owner=""
            read -r access links owner rest <<< "$metadata" || true
            if [[ -L "$dir" || ! -d "$dir" || ! -r "$dir" || ! -x "$dir" ||
                  "$access" != d* || "$owner" != 0 || "${access:8:1}" == w ]]; then
                unknown=$((unknown + 1))
            fi
            [[ "$dir" != "$base" && -d "$dir" && ! -L "$dir" && -r "$dir" && -x "$dir" ]] || continue
            for file in "$dir"/*; do
                metadata="$(command_value LC_ALL=C ls -ldn "$file" 2>/dev/null)" || metadata=""
                access="" owner=""
                read -r access links owner rest <<< "$metadata" || true
                if [[ ! "$owner" =~ ^-?[0-9]+$ ||
                      ! "$access" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]([+@.])?$ ]]; then
                    unknown=$((unknown + 1))
                    continue
                fi
                checked=$((checked + 1))
                if [[ "$owner" != 0 || "${access:2:8}" != '--------' ]]; then
                    bad=$((bad + 1))
                    ciip_display_name display "$file"
                    bad_list+=$'\n'"- ${display}: 소유자 UID ${owner}, 권한 ${access}"
                elif (( ${#access} > 10 )); then
                    unknown=$((unknown + 1))
                fi
            done
        done
    else
        unknown=1
    fi
    eval "$restore"

    printf -v command_result -- '- 점검 대상: %s\n- 확인한 계정 파일: %s개\n- 기준 위반: %s개\n- 확인 필요: %s건%s' "$base" "$checked" "$bad" "$unknown" "$bad_list"
    if (( bad > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="Trusted Mode 계정별 패스워드 파일의 소유자가 root가 아니거나 0400의 허용 비트를 벗어났습니다."
    elif (( unknown > 0 || checked == 0 )); then
        inspection_summary="Trusted Mode 계정별 패스워드 파일을 모두 확인할 수 없습니다. root 권한으로 디렉터리와 파일의 소유자·권한·ACL을 확인하세요."
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="Trusted Mode 계정별 패스워드 파일의 소유자가 root이고 권한이 0400 허용 범위입니다."
    fi
}

# 진단 수행
diagnose() {


    local target_file=""
    local metadata access="" links owner="" rest
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="HP-UX 패스워드 저장소의 소유자와 권한을 확인할 수 없습니다."
    local command_result="- 저장소 소유자·권한: 확인 불가 (경로·유형 또는 권한 조회 실패)"

    local shadow="/etc/shadow" trusted="/tcb/files/auth"
    command_none "$shadow 및 $trusted 중 단일 저장소를 확인하지 못함"
    if [[ -d "$trusted" && ! -L "$trusted" && ! -e "$shadow" && ! -L "$shadow" ]]; then
        target_file="$trusted"
    elif [[ -f "$shadow" && ! -L "$shadow" && ! -e "$trusted" && ! -L "$trusted" ]]; then
        target_file="$shadow"
    fi

    if [[ "$target_file" == "$trusted" ]]; then
        command_none "$trusted 디렉터리의 읽기 또는 접근 권한 없음"
        audit_trusted_store "$trusted"
    elif [[ -n "$target_file" ]]; then
        if metadata=$(command_exec LC_ALL=C ls -ldn "$target_file" 2>/dev/null); then
            read -r access links owner rest <<< "$metadata"
        fi
        if [[ "$owner" =~ ^-?[0-9]+$ &&
              "$access" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]([+@.])?$ ]]; then
            printf -v command_result -- '- 점검 대상: %s\n- 소유자 UID: %s\n- 권한: %s' "$target_file" "$owner" "$access"
            if [[ "$owner" != 0 || "${access:2:8}" != '--------' ]]; then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="HP-UX 패스워드 저장소 소유자가 root가 아니거나 0400의 허용 비트를 벗어났습니다."
            elif (( ${#access} > 10 )); then
                inspection_summary="확장 접근 제어 표시가 있습니다. 유효 권한이 root 읽기 범위에 있는지 확인하세요."
            else
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="HP-UX 패스워드 저장소 소유자가 root이고 권한이 0400 허용 범위입니다."
            fi
        fi
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        if [[ -d "$trusted" && ! -L "$trusted" && -f "$shadow" ]]; then
            local ref_entries
            if ciip_reference_begin; then
                if [[ ! -r "$trusted" || ! -x "$trusted" ]] || ! ref_entries=$(unix_ref_trusted "$trusted"); then ref_entries="확인 불가"; fi
                ciip_reference_end
            else
                ref_entries="확인 불가 (임시 저장 실패)"
            fi
            unix_ref_lines "계정 파일 속성" "${ref_entries:-없음}"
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

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
