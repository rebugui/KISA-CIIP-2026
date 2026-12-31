#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-67
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 중
# @Title       : 로그 디렉터리 소유자 및 권한 설정
# @Description : /var/log 권한 700 또는 750 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_unix_log_permissions() {
    local path files=0 violations=0 links=0 safe_links=0 pending=0 traversal_ok=false
    local bad_rows="" link_rows="" safe_rows="" pending_rows="" record display reason owner mode
    local roots=()
    for path in "$@"; do
        [[ -e "$path" || -L "$path" ]] || continue
        roots+=("$path")
    done

    if (( ${#roots[@]} )); then
        # 경로의 공백과 줄바꿈은 그대로 읽고 현황을 만들 때만 변환한다.
        while IFS= read -r -d '' record; do
            if (( files < 20 )) && [[ "$record" == "file "* ]]; then
                reference_paths+=("${record#file }")
            fi
            case "$record" in
                complete) traversal_ok=true ;;
                file\ *) files=$((files+1)) ;;
                safe\ *)
                    path="${record#* }"
                    ciip_display_name display "${path#* }"
                    safe_links=$((safe_links+1))
                    safe_rows+=$'\n'"  - $display (링크 대상: ${path%% *})"
                    ;;
                violation\ *)
                    record="${record#* }"
                    owner="${record%% *}"
                    record="${record#* }"
                    mode="${record%% *}"
                    ciip_display_name display "${record#* }"
                    reason=""
                    [[ "$owner" == 0 ]] || reason="root 소유 아님"
                    if (( 8#$mode & (07777 & ~0644) )); then
                        reason="${reason:+$reason, }0644 범위 초과"
                    fi
                    violations=$((violations+1))
                    bad_rows+=$'\n'"  - $display (UID $owner, $mode, $reason)"
                    ;;
                link\ *|pending\ *)
                    path="${record#* }"
                    ciip_display_name display "${path#* }"
                    if [[ "$record" == link\ * ]]; then
                        links=$((links+1))
                        link_rows+=$'\n'"  - $display (링크 대상: ${path%% *})"
                    else
                        pending=$((pending+1))
                        pending_rows+=$'\n'"  - $display (${path%% *})"
                    fi
                    ;;
            esac
        done < <(
            command_exec find -H "${roots[@]}" \( -type f -exec "$BASH" -c '
                for entry do
                    printf "file %q\0" "$entry"
                    if listing=$(LC_ALL=C ls -ldL "$entry"); then
                        read -r mode _ <<< "$listing"
                        case "$mode" in
                            -????????? | -?????????- | -?????????.) ;;
                            *) printf "pending 확장권한 %s\0" "$entry" ;;
                        esac
                    else
                        printf "pending 조회실패 %s\0" "$entry"
                    fi
                done
            ' ciip-log {} + \
                \( ! -uid 0 -o -perm -4000 -o -perm -2000 -o -perm -1000 \
                   -o -perm -0100 -o -perm -0020 -o -perm -0010 \
                   -o -perm -0002 -o -perm -0001 \) -printf 'violation %U %04m %p\0' \) \
                -o -type l -exec "$BASH" -c '
                    for entry do
                        printf "path %q\0" "$entry"
                        if ! metadata=$(LC_ALL=C stat -Lc "%u:%f" -- "$entry" 2>/dev/null) ||
                           [[ ! "$metadata" =~ ^([0-9]+):([[:xdigit:]]{4})$ ]]; then
                            printf "link 조회실패 %s\0" "$entry"
                            continue
                        fi
                        owner=${BASH_REMATCH[1]}
                        mode=$((16#${BASH_REMATCH[2]}))
                        # 대상이 root 소유 0644 이하 일반 파일이고 확장 권한도 없으면 확인을 마친 링크다.
                        if (( (mode & 0170000) == 0100000 && owner == 0 && (mode & (07777 & ~0644)) == 0 )) &&
                           listing=$(LC_ALL=C ls -ldL "$entry" 2>/dev/null); then
                            read -r flags _ <<< "$listing"
                            case "$flags" in
                                -????????? | -?????????- | -?????????.) printf "safe UID=%s,%04o %s\0" "$owner" "$((mode & 07777))" "$entry"; continue ;;
                            esac
                        fi
                        printf "link UID=%s,%04o %s\0" "$owner" "$((mode & 07777))" "$entry"
                        if (( (mode & 0170000) == 0100000 )) &&
                           { [[ "$owner" != 0 ]] || (( mode & (07777 & ~0644) )); }; then
                            printf "violation %s %04o %s\0" "$owner" "$((mode & 07777))" "$entry"
                        fi
                    done
                ' ciip-log-link {} + 2>/dev/null && printf 'complete\0'
        )
    fi

    command_result="- 확인한 일반 로그 파일: ${files}개"$'\n'"- 소유자 또는 권한 위반: ${violations}개$bad_rows"
    command_result+=$'\n'"- 별도 확인할 심볼릭 링크: ${links}개$link_rows"$'\n'"- 확장 권한 또는 조회 실패: ${pending}개$pending_rows"
    (( ! safe_links )) || command_result+=$'\n'"- 대상 파일이 기준에 맞는 심볼릭 링크: ${safe_links}개$safe_rows"
    if [[ "$traversal_ok" == false ]]; then
        command_result+=$'\n'"- 확인 범위: 로그 경로 조회 실패 또는 일부 경로 미확인 (집계 불완전)"
    else
        command_result+=$'\n'"- 확인 범위: ${roots[*]} 검색 완료"
    fi

    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root 소유가 아니거나 0644 허용 범위를 벗어난 로그 파일이 있습니다."
    elif [[ "$traversal_ok" == false ]] || (( files == 0 || links > 0 || pending > 0 )); then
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
SEVERITY="(중)"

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
    local -a reference_paths=()
    local status inspection_summary command_result
    audit_unix_log_permissions "/var/log"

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

    # root 권한 확인
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check observed '읽거나 탐색하지 못한 로그 경로의 소유자·모드·ACL 및 별도 로그 저장 위치를 확인하세요.' \
            /var/log /var/log/audit
        return
    fi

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
