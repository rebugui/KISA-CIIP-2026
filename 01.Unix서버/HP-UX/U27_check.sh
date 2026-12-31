#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-27
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : $HOME/.rhosts, hosts.equiv 사용 금지
# @Description : .rhosts, hosts.equiv 파일 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"
source "${SCRIPT_DIR}/lib/r_service_probe.sh"
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

# 확인하지 못한 신뢰 파일의 계정, 경로와 이유를 남긴다. 호출부의 unknown과 pending을 바꾼다.
record_trust_review() {
    local name display
    ciip_display_name name "$1"
    ciip_display_name display "$2"
    unknown=$((unknown + 1))
    pending+=$'\n'"- 확인 불가: $name (${display:-경로 미지정}), $3"
}

audit_unix_r_command_trust() {
    local account_file="$1" trust_file="$2"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 홈의 r 서비스 신뢰 파일을 모두 확인할 수 없습니다."
    command_result="- 신뢰 파일: 확인 불가 ($account_file 읽기 실패)"
    local files=("$trust_file") expected_owners=(0)
    local accounts=("시스템") details="" display name
    local account uid home file metadata owner mode rules index ls_flags owner_value uid_value pending=""
    ls_flags="$(unix_access_ls_flags)"
    local service_state="${CIIP_R_COMMAND_SERVICE_STATE:-UNKNOWN}"
    local checked=0 violations=0 unknown=0
    case "$service_state" in
        ACTIVE|INACTIVE) ;;
        *) service_state="UNKNOWN" ;;
    esac
    # 담당자 값(INACTIVE)보다 점검기가 확인한 사실을 우선한다.
    r_observed=""
    if [[ "$service_state" == INACTIVE ]]; then
        r_observed="$(ciip_r_service_probe /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d)"
        case "$r_observed" in
            active) service_state=ACTIVE ;;
            trace) service_state=UNKNOWN ;;
        esac
    fi

    if [[ -r "$account_file" ]]; then
        while IFS=: read -r account _ uid _ _ home _ || [[ -n "$account$uid$home" ]]; do
            if [[ ! "$uid" =~ ^-?[0-9]+$ || "$home" != /* ]]; then
                record_trust_review "$account" "$home" "UID(${uid:-없음}) 또는 홈 경로 형식 확인 불가"
                continue
            fi
            if unix_path_blocked "$home/.rhosts"; then
                record_trust_review "$account" "$home/.rhosts" "접근 거부로 조회 불가"
                continue
            fi
            files+=("$home/.rhosts")
            expected_owners+=("$uid")
            accounts+=("$account")
        done < <(ciip_account_list passwd "$account_file" homes)
        for index in "${!files[@]}"; do
            file="${files[index]}"
            [[ -e "$file" || -L "$file" ]] || continue
            if [[ -L "$file" || ! -f "$file" ]]; then
                record_trust_review "${accounts[index]}" "$file" "심볼릭 링크이거나 일반 파일이 아님"
                continue
            fi
            if ! metadata="$(read_unix_file_metadata "$file")" ||
               [[ ! "$metadata" =~ ^([0-7]{4}):(-?[0-9]+)$ ]]; then
                record_trust_review "${accounts[index]}" "$file" "소유자·권한 조회 불가"
                continue
            fi
            mode="${BASH_REMATCH[1]}" owner="${BASH_REMATCH[2]}" uid="${expected_owners[index]}"
            if ! rules="$(command_exec awk '/^[[:space:]]*#/ { next }
                $1 ~ /^\+|\+$/ || $2 ~ /^\+|\+$/ { wildcards++ }
                END { print wildcards+0 }' "$file" 2>/dev/null)"; then
                record_trust_review "${accounts[index]}" "$file" "내용 조회 불가"
                continue
            fi
            unix_uid_number owner_value "$owner"
            unix_uid_number uid_value "$uid"
            checked=$((checked + 1))
            if (( (owner_value != 0 && owner_value != uid_value) || (8#$mode & ~0600) != 0 || rules > 0 )); then
                violations=$((violations + 1))
                ciip_display_name display "$file"
                ciip_display_name name "${accounts[index]}"
                details+=$'\n'"- 위반: $name ($display), 소유자 UID $owner, 허용 UID 0 또는 $uid, 권한 $mode, 전체 허용 규칙 ${rules}건"
            elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
                record_trust_review "${accounts[index]}" "$file" "확장 권한 또는 조회 상태 확인 필요"
            fi
        done
        if (( violations > 0 )) && [[ "$service_state" == UNKNOWN && -z "$r_observed" ]] &&
           [[ "$(ciip_r_service_probe /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d)" == active ]]; then
            service_state=ACTIVE
        fi
        local service_label="확인 불가"
        case "$service_state" in
            ACTIVE) service_label="사용 중" ;;
            INACTIVE) service_label="미사용" ;;
        esac
        printf -v command_result -- '- 서비스 상태: %s\n- 신뢰 파일: %s건\n- 기준 미충족: %s건\n- 확인 불가: %s건' "$service_label" "$checked" "$violations" "$unknown"
        command_result+="$details$pending"
        if [[ "$service_state" == INACTIVE ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="rlogin, rsh, rexec 서비스가 사용되지 않는 것으로 확인했습니다."
        elif (( violations > 0 )) && [[ "$service_state" == ACTIVE ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="r 서비스가 사용 중이고 신뢰 파일의 소유권·권한 또는 와일드카드 기준을 위반했습니다."
        elif (( violations > 0 )); then
            inspection_summary="신뢰 파일의 소유권·권한 또는 전체 허용 규칙에 문제가 있습니다. r 서비스에서 해당 파일을 사용하는지 확인하세요."
        elif (( unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 기본 경로의 r 서비스 신뢰 파일이 없거나 소유권·권한·전체 허용 규칙 기준을 충족합니다."
        fi
    fi
    if [[ -n "$r_observed" ]]; then
        command_result+=$'\n- 담당자 입력: r 서비스 미사용'
        command_result+=$'\n'"- 점검 결과: $([[ "$r_observed" == active ]] && echo 'r 서비스 사용 중' || echo 'r 서비스 사용 흔적 있음(설정 항목 또는 TCP 512~514 수신)')"
        if [[ "$diagnosis_result" != VULNERABLE ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="서비스 미사용으로 지정했지만 r 서비스가 사용 중이거나 사용 흔적이 있습니다. 서비스 상태와 신뢰 파일을 확인하세요."
        fi
    fi
    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_trust "${files[@]}"
    fi
}






ITEM_ID="U-27"
ITEM_NAME='$HOME/.rhosts, hosts.equiv 사용 금지'
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="r-command를 통한 별도의 인증 없는 관리자 권한 원격 접속을 차단하기 위함"
GUIDELINE_THREAT="r-command(rlogin, rsh 등)에 보안 설정이 적용되지 않을 경우, 원격지의 공격자가 관리자 권한으로 목표 시스템상 임의의 명령을 수행시킬 수 있으며, 명령어 원격 실행을 통해 중요 정보 유출 및 시스템 장애를 유발 또는 공격자의 백도어 등으로도 활용될 수 있는 위험이 존재함 해당 파일은 r-command 서비스의 접근 통제에 관련된 파일이며, 권한 설정이 부적절한 경우 r-command 서비스 사용 권한을 임의로 등록하여 무단 사용 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="rlogin,rsh,rexec 서비스를 사용하지 않거나, 사용 시 아래와 같은 설정이 적용된 경우 1. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 소유자가 root 또는 해당 계정인 경우 2. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 권한이 600 이하인 경우 3. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 설정에'+'설정이 없는 경우"
GUIDELINE_CRITERIA_BAD="rlogin,rsh,rexec 서비스를 사용하며 아래와 같은 설정이 적용되지 않은 경우 1. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 소유자가 root 또는 해당 계정이 아닌 경우 2. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 권한이 600을 초과한 경우 3. /etc/hosts.equiv 및 \$HOME/.rhosts 파일 설정에 '+' 설정이 존재하는 경우"
GUIDELINE_REMEDIATION="/etc/hosts.equiv, \$HOME/.rhosts 파일 소유자 및 권한 변경, 허용 호스트 및 계정 등록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_r_command_trust /etc/passwd /etc/hosts.equiv

    [[ "${CIIP_R_COMMAND_SERVICE_STATE:-}" == INACTIVE && -z "$r_observed" ]] || ciip_account_gate --homes /etc/passwd passwd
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
