#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-43
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : NIS, NIS+ 점검
# @Description : NIS 실행 및 기동 설정과 NIS+ 사용 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"
source "${SCRIPT_DIR}/lib/aix_startup.sh"

audit_unix_nis_evidence() {
    local platform="$1" etc="$2" result file variable
    local running=0 nisplus=0 native_running=0 configured=0 unknown=0 leftover=0
    local nis='ypbind|ypserv|(rpc[.])?yp(passwdd|xfrd|updated)'
    local pair='^([0-9]+):([0-9]+)$'
    local details="" display running_count="확인 불가" nisplus_count="확인 불가"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="NIS 실행 상태 또는 구성 범위를 모두 확인할 수 없습니다."

    if result=$(command_exec LC_ALL=C ps -e -o comm 2>/dev/null | awk -v names="$nis" -v uid="$EUID" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            if (name == "init") init=1
            if (name ~ ("^(" names ")$")) { active++; list=list "\n- NIS 프로세스: " name }
            if (name == "rpc.nisd" || name == "nisd") { plus++; list=list "\n- NIS+ 프로세스: " name }
        }
        # 일반 계정에 init도 NIS 데몬도 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
        END { if (!seen) exit 1; printf "%d:%d:%d%s", active, plus, (uid != 0 && !init), list }
    ') && [[ "${result%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([01])$ ]]; then
        running="${BASH_REMATCH[1]}"
        nisplus="${BASH_REMATCH[2]}"
        details+="${result#"${BASH_REMATCH[0]}"}"
        running_count="${running}개" nisplus_count="${nisplus}개"
        if [[ "${BASH_REMATCH[3]}" == 1 ]]; then
            (( running > 0 )) || { running_count="확인 불가"; unknown=$((unknown + 1)); }
            (( nisplus > 0 )) || nisplus_count="확인 불가"
        fi
    else
        unknown=$((unknown + 1))
    fi

    command_read_files "$etc/nsswitch.conf" "$etc/yp.conf"
    file="$etc/nsswitch.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(command_exec awk '
            { sub(/#.*/, ""); gsub(/\[[^]]*\]/, "") }
            /^[[:space:]]*[^[:space:]:]+[[:space:]]*:/ {
                sub(/^[^:]*:/, "")
                for (i=1; i<=NF; i++) if ($i == "nis") { count++; list=list "\n- nsswitch.conf:" NR " nis" }
            }
            END { print (count+0) list }
        ' "$file" 2>/dev/null); then
            leftover=$((leftover + ${result%%$'\n'*}))
            details+="${result#"${result%%$'\n'*}"}"
        else
            unknown=$((unknown + 1))
        fi
    fi
    file="$etc/yp.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(command_exec awk '
            { sub(/#.*/, "") }
            NF { count++; list=list "\n- yp.conf:" NR " NIS 설정" }
            END { print (count+0) list }
        ' "$file" 2>/dev/null); then
            leftover=$((leftover + ${result%%$'\n'*}))
            details+="${result#"${result%%$'\n'*}"}"
        else
            unknown=$((unknown + 1))
        fi
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C lssrc -g yp 2>/dev/null | awk -v names="$nis" '
                $1 ~ ("^(" names ")$") && $2 == "yp" {
                    if ($NF != "inoperative") list=list "\n- SRC: " $1 " " $NF
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                    seen++
                }
                END { if (!seen) exit 1; printf "%d:%d%s", active, unknown, list }
            ') && [[ "${result%%$'\n'*}" =~ $pair ]]; then
                details+="${result#"${BASH_REMATCH[0]}"}"
                native_running="${BASH_REMATCH[1]}"
                unknown=$((unknown + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
            fi
            # 지금 꺼져 있어도 부팅 때 시작되면 비활성화로 보지 않는다.
            local startup_count=0 startup_unknown=0 startup_details=""
            aix_startup_nis "$etc/inittab" "$etc/rc.nfs" "$etc/rc.d"
            configured=$((configured + startup_count))
            unknown=$((unknown + startup_unknown))
            details+="$startup_details"
            ;;
        HP-UX)
            local found=false
            for file in "$etc/rc.config.d/namesvrs" "$etc/rc.config.d/namesrvs"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ ! -f "$file" ]]; then
                    unknown=$((unknown + 1))
                    continue
                fi
                for variable in NIS_CLIENT NIS_MASTER_SERVER NIS_SLAVE_SERVER; do
                    if result=$(read_unix_startup_switch "$file" "$variable"); then
                        case "$result" in
                            enabled)
                                configured=$((configured + 1))
                                found=true
                                ciip_display_name display "$file"
                                details+=$'\n'"- $display: $variable=1"
                                ;;
                            disabled) found=true ;;
                            unknown) unknown=$((unknown + 1)) ;;
                        esac
                    else
                        unknown=$((unknown + 1))
                    fi
                done
            done
            [[ "$found" == true ]] || unknown=$((unknown + 1))
            ;;
        Solaris)
            if result=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/nis\/(client|server)(:|$)/ {
                    if ($1 == "online" || $1 == "degraded") active++
                    else if ($1 != "disabled") uncertain++
                    if ($1 != "disabled") list=list "\n- SMF: " $2 " " $1
                }
                END { if (!seen) exit 1; printf "%d:%d%s", active, uncertain, list }
            ') && [[ "${result%%$'\n'*}" =~ $pair ]]; then
                details+="${result#"${BASH_REMATCH[0]}"}"
                native_running="${BASH_REMATCH[1]}"
                configured=$((configured + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    # HP-UX·Solaris는 기동 변수·SMF 비활성이 확인되면 남은 이름 서비스 설정을 참고로만 남긴다.
    [[ "$platform" != AIX ]] || configured=$((configured + leftover))
    printf -v command_result -- '- NIS 데몬: %s\n- 서비스 활성 상태: %s건\n- NIS+ 데몬: %s\n- NIS 구성 또는 상태 확인 필요: %s건\n- 조회 불가: %s건\n- 남은 이름 서비스 설정: %s건' \
        "$running_count" "$native_running" "$nisplus_count" "$configured" "$unknown" "$leftover"
    command_result+="$details"
    if (( running + native_running > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="NIS 데몬 또는 서비스의 실행 근거가 확인됐습니다."
    elif (( configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 NIS 실행 또는 활성 설정을 찾지 못했습니다."
    elif (( configured > 0 )); then
        inspection_summary="NIS 기동 또는 클라이언트 설정이 있습니다. 실제 사용 여부를 확인하세요."
    fi
}




ITEM_ID="U-43"
ITEM_NAME="NIS, NIS+ 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전하지 않은 NIS 서비스를 비활성화하고 안전한 NIS+ 서비스를 활성화하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="NIS 서비스가 활성화된 경우, 비인가자가 타 시스템의 root 권한까지 탈취할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="NIS 서비스가 비활성화되어 있거나, 불가피하게 사용 시 NIS+서비스를 사용하는 경우"
GUIDELINE_CRITERIA_BAD="NIS 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="NIS 관련 서비스 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {

    local status inspection_summary command_result
    audit_unix_nis_evidence AIX /etc

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_nis /etc/rc.d /etc/inittab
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

    verify_result_saved "${ITEM_ID}"

    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    check_disk_space

    diagnose

    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
