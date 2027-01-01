#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-67
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 중
# @Title       : 로그 디렉터리 소유자 및 권한 설정
# @Description : 로그 파일 소유자 및 허용 권한 0644 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/unix_evidence.sh"
command_log_start

audit_unix_log_permissions() {
    local path totals files=0 violations=0 links=0 pending=0 traversal_ok=false
    local ls_flags=-ldL owner_flag=-user platform
    local inspect_file details=""
    local extra_files=0 unavailable="" skipped_links=0 skipped_pending=0
    local roots=() find_options=(-H)
    if ! platform=$(command_exec uname -s 2>/dev/null) || [[ ! "$platform" =~ [^[:space:]] ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="운영체제를 확인할 수 없어 로그 권한 점검 방식을 결정하지 못했습니다."
        command_result="- 운영체제 (uname -s): 확인 불가 (조회 실패 또는 빈 응답)"
        return 0
    fi
    case "$platform" in
        AIX) ls_flags=-eldL ;;
        Linux) owner_flag=-uid ;;
        HP-UX)
            if ! command_exec find -H . -prune >/dev/null 2>&1; then
                find_options=()
            fi
            ;;
    esac

    for path in "$@"; do
        case "$path" in
            /var/adm/wtmp|/var/adm/cron/log)
                if [[ -f "$path" ]]; then
                    extra_files=$((extra_files + 1))
                elif [[ -e "$path" || -L "$path" ]] || unix_path_blocked "$path"; then
                    if [[ -L "$path" ]]; then
                        skipped_links=$((skipped_links + 1))
                    else
                        skipped_pending=$((skipped_pending + 1))
                    fi
                    unavailable+=$'\n'"- $path: 일반 로그 파일 확인 불가"
                    continue
                fi ;;
        esac
        [[ -e "$path" || -L "$path" ]] || continue
        # Resolve a directory operand without following symlinks within it.
        if [[ -z "${find_options[0]:-}" && -L "$path" && -d "$path" ]]; then
            path="$path/."
        fi
        roots+=("$path")
    done

    if [[ -n "${roots[0]:-}" ]]; then
        # Test each forbidden bit individually for native find implementations.
        # find가 판정한 결과와 같은 파일의 ls 자료를 한 번만 읽는다.
        inspect_file="$(declare -f ciip_display_name)"'
                flags=$1
                shift
                for entry do
                    printf "file\n"
                    reason=$0
                    if listing=$(LC_ALL=C ls "$flags" "$entry"); then
                        read -r mode _ owner _ <<< "$listing"
                        case "$mode" in
                            -????????? | -?????????- | -?????????.) ;;
                            *) printf "pending\n"; reason="확장 권한 확인" ;;
                        esac
                    else
                        printf "pending\n"
                        reason="조회 실패"
                        mode="확인 불가" owner="확인 불가"
                    fi
                    if [[ "$0" == violation ]]; then
                        printf "violation\n"
                        case "$entry" in /var/adm/wtmp|/var/adm/cron/log) printf "aix_notice\n" ;; esac
                        reason="위반"
                    fi
                    if [[ "$reason" != ok ]]; then
                        ciip_display_name display "$entry"
                        printf "detail   - %s %s (소유자 %s, 권한 %s)\n" "$reason" "$display" "$owner" "$mode"
                    fi
                done
        '
        if totals=$(set -o pipefail
            command_exec find "${find_options[@]}" "${roots[@]}" \( -type f \( \
                \( ! "$owner_flag" 0 -o -perm -4000 -o -perm -2000 -o -perm -1000 \
                   -o -perm -0100 -o -perm -0020 -o -perm -0010 \
                   -o -perm -0002 -o -perm -0001 \) -exec "$BASH" -c "$inspect_file" violation "$ls_flags" {} + \
                -o -exec "$BASH" -c "$inspect_file" ok "$ls_flags" {} + \) \) \
                -o -type l -exec "$BASH" -c "$(declare -f ciip_display_name)"'
                    platform=$1
                    shift
                    for entry do
                        printf "link\n"
                        ciip_display_name display "$entry"
                        printf "detail   - 링크 확인 %s\n" "$display"
                        [[ "$platform" == Linux ]] || continue
                        metadata=$(LC_ALL=C stat -Lc "%u:%f" -- "$entry" 2>/dev/null) || continue
                        [[ "$metadata" =~ ^([0-9]+):([[:xdigit:]]{4})$ ]] || continue
                        owner=${BASH_REMATCH[1]}
                        mode=$((16#${BASH_REMATCH[2]}))
                        # Only inspect the linked inode if it is a regular file.
                        if (( (mode & 0170000) == 0100000 )) &&
                           { [[ "$owner" != 0 ]] || (( mode & (07777 & ~0644) )); }; then
                            printf "violation\n"
                            printf "detail   - 위반 %s (UID %s, 권한 %04o)\n" "$display" "$owner" "$((mode & 07777))"
                        fi
                    done
                ' ciip-log-link "$platform" {} + 2>/dev/null |
            awk '$1=="detail" { print substr($0,8); next }
                 { n[$1]++ }
                 END {
                     if (n["aix_notice"]) print "- AIX 기본 상태에서는 소유자가 adm 등일 수 있으므로, 변경 전에 로그인 기록·cron 동작에 미치는 영향을 확인하세요."
                     print n["file"]+0, n["violation"]+0, n["link"]+0, n["pending"]+0
                 }'
        ); then
            traversal_ok=true
        fi
        if [[ "$totals" == *$'\n'* ]]; then details=$'\n'"${totals%$'\n'*}"; fi
        if ! read -r files violations links pending <<< "${totals##*$'\n'}" ||
           [[ ! "$files $violations $links $pending" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+$ ]]; then
            files=0 violations=0 links=0 pending=0 traversal_ok=false
        fi
    fi

    printf -v command_result -- '- 일반 로그 파일: %s개\n- 소유자 또는 권한 위반: %s개\n- 별도 확인할 심볼릭 링크: %s개\n- 별도 확인할 확장 권한 또는 조회 실패: %s개' \
        "$files" "$violations" "$((links + skipped_links))" "$((pending + skipped_pending))"
    command_result+="$details$unavailable"
    if [[ "$traversal_ok" == false ]]; then
        command_result+=$'\n'"- 로그 경로: 조회 실패 또는 일부 경로 미확인"
    fi

    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root 소유가 아니거나 0644 허용 범위를 벗어난 로그 파일이 있습니다."
    elif [[ "$traversal_ok" == false || -n "$unavailable" ]] || (( files <= extra_files || links > 0 || pending > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="미확인 로그 경로, 별도 로그 저장 위치 또는 확장 권한을 검토하세요."
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 표준 경로의 로그 파일은 root 소유이며 권한이 0644 범위에 있습니다."
    fi
}



ITEM_ID="U-67"
ITEM_NAME="로그 디렉터리 소유자 및 권한 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="로그 파일을 관리자만 제어할 수 있게하여 비인가자의 임의적인 파일 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그에 대한 접근 통제가 미흡할 경우, 비인가자가 로그에서 정보를 획득하거나 로그 자체를 변조할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 내 로그 파일의 소유자가 root이고, 권한이 644 이하인 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 내 로그 파일의 소유자가 root가 아니거나, 권한이 644를 초과하는 경우"
GUIDELINE_REMEDIATION="디렉터리 내 로그 파일 소유자 및 권한 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result
    audit_unix_log_permissions "/var/log" "/var/adm/messages" /var/adm/*.log /var/adm/syslog /var/adm/sulog \
        /var/adm/wtmp /var/adm/cron/log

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
