#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-40
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : NFS 접근 통제
# @Description : NFS exports 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local available_mb=$(df -m . | tail -1 | awk '{print $4}')

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF

    echo "${result_path}.txt"
}

save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    command_executed="stat -L -c '%u:%a:%U' ${file}"
    if [[ -f "$file" ]] &&
       metadata="$(stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="${file} 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=" / 확장 ACL 또는 권한 표시 확인 필요"
                inspection_summary="${file}의 유효 접근 권한을 확인하세요."
                return 0
            fi
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="${file} 소유자가 허용되며 권한이 ${allowed}의 허용 비트 범위에 있습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="${file} 소유자가 허용되지 않거나 ${allowed}의 허용 비트 범위를 벗어났습니다."
        fi
    fi
}



ITEM_ID="U-40"
ITEM_NAME="NFS 접근 통제"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="접근 권한이 없는 비인가자의 접근을 통제하기 위함"
GUIDELINE_THREAT="접근 통제 설정이 적절하지 않을 경우, 인증 절차 없이 비인가자가 디렉터리나 파일의 접근이 가능하며, 해당 공유 시스템에 원격으로 마운트하여 중요 파일을 변조하거나 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접근 통제가 설정되어 있으며 NFS 설정 파일 접근 권한이 644 이하인 경우"
GUIDELINE_CRITERIA_BAD="접근 통제가 설정되어 있지 않고 NFS 설정 파일 접근 권한이 644를 초과하는 경우"
GUIDELINE_REMEDIATION="NFS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 불가피하게 사용 시 접근 통제 설정 및 NFS 설정 파일 접근 권한 644 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    local file counts rows=0 unrestricted=0 unsafe_options=0 bad_permissions=0 unknown=0
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_linux_root_file "$file" 0644
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)); continue ;;
        esac
        if counts="$(awk '
            { sub(/#.*/, "") }
            NF == 0 { next }
            { rows++ }
            /["\\]/ { unknown++; next }
            {
                for (i=2; i<=NF; i++) {
                    client=$i
                    sub(/[(].*$/, "", client)
                    if (client == "*" || client == "0.0.0.0/0" || client == "::/0" || client == "") broad++
                    if ($i ~ /[(,](no_root_squash|insecure)([,)]|$)/) unsafe++
                }
            }
            END { printf "%d:%d:%d:%d", rows, broad, unsafe, unknown }
        ' "$file" 2>/dev/null)" &&
           [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            rows=$((rows + BASH_REMATCH[1]))
            unrestricted=$((unrestricted + BASH_REMATCH[2]))
            unsafe_options=$((unsafe_options + BASH_REMATCH[3]))
            unknown=$((unknown + BASH_REMATCH[4]))
        else
            unknown=$((unknown + 1))
        fi
    done
    local ganesha_config="/etc/ganesha/ganesha.conf" ganesha_evidence=""
    if [[ -e "$ganesha_config" || -L "$ganesha_config" ]]; then
        audit_linux_root_file "$ganesha_config" 0644
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        ganesha_evidence=" / NFS-Ganesha 기본 설정 파일 확인, 공유·클라이언트 정책은 추가 대조 필요"
    fi

    local exports active_exports
    if command -v dbus-send >/dev/null 2>&1 &&
       exports="$(LC_ALL=C dbus-send --system --print-reply --reply-timeout=2000 \
           --dest=org.ganesha.nfsd /org/ganesha/nfsd/ExportMgr \
           org.ganesha.nfsd.exportmgr.ShowExports 2>/dev/null)" &&
       active_exports="$(awk '
           /^[[:space:]]*uint16[[:space:]]+[0-9]+[[:space:]]*$/ && $2 > 0 { count++ }
           END { print count+0 }
       ' <<< "$exports")"; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 ${active_exports}개"
    elif [[ -n "$ganesha_evidence" ]]; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 조회 불가"
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="활성 NFS 공유의 클라이언트 제한과 권한을 기관 승인 목록에 대조하세요."
    command_result="공유 설정 ${rows}행, 전체 허용 또는 클라이언트 미지정 옵션 ${unrestricted}건, no_root_squash·insecure ${unsafe_options}건, 권한 기준 미충족 ${bad_permissions}건, 추가 확인 ${unknown}건${ganesha_evidence}"
    command_executed="기본 NFS exports 접근 설정, 설정 권한 및 NFS-Ganesha D-Bus 공유 수 조회"
    if (( bad_permissions > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="기본 NFS 설정 파일 중 소유자 또는 0644 권한 기준을 벗어난 파일이 있습니다."
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
