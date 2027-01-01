#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-08
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (중)
# @Title       : 관리자 그룹에 최소한의 계정 포함
# @Description : 관리자 권한이 있는 그룹(root, wheel 등)에 불필요한 계정 포함 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-08"
ITEM_NAME="관리자 그룹에 최소한의 계정 포함"
SEVERITY="(중)"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 그룹에 최소한의 필요 계정만 존재하는지 확인하여 불필요한 권한 남용을 점검하기 위함"
GUIDELINE_THREAT="시스템을 관리하는 root 계정이 속한 그룹은 시스템 운영 파일에 대한 접근 권한이 부여되어 있으므로 해당 관리자 그룹에 속한 계정이 비인가자에게 유출될 경우, 관리자 권한으로 시스템에 접근하여 계정 정보 유출, 환경 설정 파일 및 디렉터리 변조 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 그룹에 불필요한 계정이 등록되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="관리자 그룹에 불필요한 계정이 등록된 경우"
GUIDELINE_REMEDIATION="관리자 그룹에 등록된 계정 확인 후 불필요한 계정 제거하도록 설정"

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="관리자 그룹에 불필요한 계정이 없습니다."
    local root_members="" wheel_members="" root_rc=0 wheel_rc=0 wheel_gid="" root_row wheel_row
    local row_name row_pass row_gid row_members has_extra=false invalid=false

    # 같은 그룹이 여러 행에 나뉘어 있어도 구성원과 기본 GID를 모두 대조한다.
    root_row=$(command_exec grep "^root:" /etc/group) || root_rc=$?
    wheel_row=$(command_exec grep "^wheel:" /etc/group) || wheel_rc=$?
    while IFS=: read -r row_name row_pass row_gid row_members; do
        [[ -n "$row_name" ]] || continue
        if [[ ! "$row_gid" =~ ^[0-9]+$ ]]; then
            invalid=true
        elif [[ "$row_name" == wheel ]]; then
            wheel_gid+="${wheel_gid:+,}$row_gid"
        fi
        if [[ "$row_name" == root ]]; then
            root_members+="${root_members:+,}$row_members"
        else
            wheel_members+="${wheel_members:+,}$row_members"
        fi
        if [[ ! "$row_members" =~ ^[[:space:]]*(root[[:space:]]*)?(,[[:space:]]*(root[[:space:]]*)?)*$ ]]; then
            has_extra=true
        fi
    done <<< "$root_row"$'\n'"$wheel_row"
    local primary="" primary_ok=true
    if ! primary=$(ciip_account_list passwd /etc/passwd | awk -F: -v wheel="$wheel_gid" '
        BEGIN {
            n = split(wheel, gids, ",")
            for (i=1; i<=n; i++)
                if (gids[i] ~ /^[0-9]+$/ && gids[i]+0 != 0) admin[gids[i]+0] = gids[i]
        }
        $1 == "root" || $4 !~ /^[0-9]+$/ { next }
        $4 ~ /^0+$/ && !($1 ":" $3 ~ /^(sync:5|shutdown:6|halt:7|operator:11)$/) {
            print $1 " (기본 GID 0)"
        }
        ($4+0) in admin {
            print $1 " (기본 그룹 wheel, GID " admin[$4+0] ")"
        }
    '); then
        primary_ok=false
    fi

    if (( root_rc > 1 || wheel_rc > 1 )) || [[ "$invalid" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="root 또는 wheel 그룹 조회 실패나 GID 형식 오류로 관리자 그룹 구성원을 확인할 수 없습니다."
    elif [[ "$has_extra" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="관리자 그룹에 등록된 계정이 식별되었습니다. 현황의 그룹별 구성원 필드를 보고 인가된 사용자인지 확인하세요."
    elif [[ "$primary_ok" != true || -n "$primary" ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="기본 그룹이 관리자 그룹인 계정이 있거나 계정 목록을 확인할 수 없습니다. 인가된 사용자인지 확인하세요."
    elif (( root_rc == 1 )); then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="/etc/group을 읽을 수 없거나 root 그룹 정보가 없습니다. 관리자 그룹 구성원을 확인하세요."
    fi

    local root_note="${root_members:-추가 구성원 없음}" wheel_note="${wheel_members:-추가 구성원 없음}"
    case "$root_rc" in
        0) ;;
        1) root_note="그룹 없음" ;;
        *) root_note="확인 불가 (조회 실패)" ;;
    esac
    case "$wheel_rc" in
        0) ;;
        1) wheel_note="그룹 없음" ;;
        *) wheel_note="확인 불가 (조회 실패)" ;;
    esac
    local display entry primary_list="" primary_count=0
    ciip_display_name display "$root_note"
    local command_result="- root 그룹 구성원 필드(보조): $display"
    ciip_display_name display "$wheel_note"
    command_result+=$'\n'"- wheel 그룹 구성원 필드(보조): $display"
    if [[ -n "$primary" ]]; then
        while IFS= read -r entry; do
            ciip_display_name display "$entry"
            primary_list+=$'\n'"  - $display"
            primary_count=$((primary_count + 1))
        done <<< "$primary"
    fi
    if [[ "$primary_ok" == true ]]; then
        command_result+=$'\n'"- 기본 그룹 확인 대상: ${primary_count}명$primary_list"
    else
        command_result+=$'\n'"- 기본 그룹 확인 대상: 확인 불가 (계정 조회 실패)$primary_list"
    fi

    # 관리자 그룹과 숫자 GID가 같은 다른 로컬 그룹도 대조한다.
    local alias_members="" alias_review="" alias_row alias_display
    if ! alias_members=$(command_exec awk -F: -v wheel="$wheel_gid" '
        function normalize_gid(g) {
            sub(/^0+/, "", g)
            return (g == "" ? "0" : g)
        }
        BEGIN {
            admin["0"]=1
            n=split(wheel, gids, ",")
            for (i=1; i<=n; i++)
                if (gids[i] ~ /^[0-9]+$/) admin[normalize_gid(gids[i])]=1
        }
        /^[[:space:]]*([#+-]|$)/ { next }
        NF != 4 || $1 == "" || $3 !~ /^[0-9]+$/ { bad=1; next }
        {
            gid=normalize_gid($3)
            if ($1 == "root" || $1 == "wheel" || !(gid in admin)) next
            n=split($4, members, ",")
            for (i=1; i<=n; i++) {
                user=members[i]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", user)
                if (user != "" && user != "root" && !seen[$1,gid,user]++)
                    print user " (보조 그룹 " $1 ", GID " gid ")"
            }
        }
        END { if (bad) exit 1 }
    ' /etc/group 2>/dev/null); then
        alias_review="/etc/group에서 관리자 그룹과 GID가 같은 보조 그룹 구성원을 확인할 수 없습니다."
        command_result+=$'\n- 관리자 그룹과 GID가 같은 보조 그룹: 확인 불가'
    fi
    if [[ -n "$alias_members" ]]; then
        while IFS= read -r alias_row; do
            ciip_display_name alias_display "$alias_row"
            command_result+=$'\n'"- $alias_display"
        done <<< "$alias_members"
        alias_review="관리자 그룹과 GID가 같은 보조 그룹 구성원의 승인 여부를 확인하세요."
    fi
    if [[ "$diagnosis_result" == GOOD && -n "$alias_review" ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="$alias_review"
    fi

    ciip_account_gate passwd group
    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect 'root 및 wheel 그룹의 실제 구성원과 기관의 승인 관리자 명단을 대조하세요.' \
            /etc/group /etc/passwd
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
