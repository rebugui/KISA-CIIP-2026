#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-51
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : DNS 서비스의 취약한 동적 업데이트 설정 금지
# @Description : allow-update 설정 확인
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

audit_unix_bind_policy() {
    local mode="$1"
    local config="${CIIP_BIND_CONFIG:-}" candidate checker="" counts
    local matches=0 broad blocked review keys primary_review forwarded forwarding_blocked forwarding_review
    local format='^([0-9]+[[:space:]]){2}[0-9]+$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로와 영역별 전송 제한을 확인하세요."
    command_executed="named-checkconf -c -p -x로 영역별 allow-transfer 적용 정책 조회"
    command_result=""
    if [[ "$mode" == update ]]; then
        format='^([0-9]+[[:space:]]){7}[0-9]+$'
        inspection_summary="실제 DNS 서비스의 동적 업데이트 범위와 키·주 서버 승인 정책을 대조하세요."
        command_executed="named-checkconf -c -p -x로 영역별 업데이트 및 전달 정책 조회"
    fi

    if [[ -z "$config" ]]; then
        for candidate in /etc/named.conf /etc/bind/named.conf; do
            [[ -e "$candidate" || -L "$candidate" ]] || continue
            matches=$((matches + 1))
            config="$candidate"
        done
        if (( matches != 1 )); then
            command_result="기본 BIND 설정 후보 ${matches}개. CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요."
            return 0
        fi
    elif [[ "$config" != /* ]]; then
        command_result="CIIP_BIND_CONFIG는 절대 경로로 지정해야 합니다."
        return 0
    fi
    if [[ ! -f "$config" || ! -r "$config" ]]; then
        command_result="지정된 BIND 설정 파일 조회 불가"
        return 0
    fi

    if ! checker=$(command -v named-checkconf); then
        for candidate in /usr/sbin/named-checkconf /usr/local/sbin/named-checkconf /opt/freeware/sbin/named-checkconf; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$checker" ]]; then
        command_result="named-checkconf 조회 불가"
        return 0
    fi

    # Read canonical policy with plugin loading suppressed and shared keys masked.
    local query=("$checker" -c -p -x "$config")
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 10 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 10 "${query[@]}")
    fi
    if ! counts=$(set -o pipefail
        LC_ALL=C "${query[@]}" 2>/dev/null | LC_ALL=C awk -v mode="$mode" '# Read canonical named-checkconf output. Treat complex ACLs as needing review.
function effective_policy(zone, policy_name,    result) {
    result = policy["zone:" zone, policy_name]
    if (!result && inherited[zone]) result = policy[inherited[zone], policy_name]
    if (!result) result = policy["global", policy_name]
    return result
}
/^[[:space:]]*};[[:space:]]*$/ {
    if (depth == acl_depth && acl_depth > 0) {
        if (qualified) policy[acl_owner, acl_kind] = "review"
        else policy[acl_owner, acl_kind] = acl == "any;" ? "any" : acl == "none;" ? "none" : "review"
        acl_depth = 0
    }
    delete scope[depth]
    delete block[depth]
    if (depth == 0) invalid = 1
    else depth--
    next
}
acl_depth > 0 {
    token = $0
    gsub(/[[:space:]"]/, "", token)
    acl = acl token
    if ($0 ~ /[{][[:space:]]*$/) depth++
    next
}
$1 == "plugin" { review++ }
scope[depth] == "view" && ($1 ~ /^(match-clients|match-destinations)$/ ||
    ($1 == "match-recursive-only" && $2 == "yes;")) { restricted_view[block[depth]] = 1 }
/[{][[:space:]]*$/ {
    parent = block[depth]
    kind = scope[depth]
    depth++
    if ($1 == "catalog-zones" || $1 == "dlz" || $1 == "dyndb") review++
    if (depth == 1 && $1 == "options") {
        scope[depth] = "options"
        block[depth] = "global"
    } else if (depth == 1 && $1 == "view") {
        scope[depth] = "view"
        block[depth] = "view:" ++views
        if (views > 1) restricted_view[block[depth]] = 1
    } else if ((depth == 1 || kind == "view") && $1 == "zone") {
        scope[depth] = "zone"
        block[depth] = "zone:" ++zones
        inherited[zones] = parent
    } else if (mode == "update" && kind == "zone" && $1 == "update-policy") {
        key_policy[parent] = 1
    } else if ((kind == "options" || kind == "view" || kind == "zone") &&
               ((mode == "update" && $1 ~ /^(allow-update|allow-update-forwarding)$/) ||
                (mode != "update" && $1 == "allow-transfer"))) {
        acl_depth = depth
        qualified = (NF != 2 || $2 != "{")
        acl_owner = parent
        acl_kind = $1
        acl = ""
    }
    next
}
scope[depth] == "zone" && mode == "update" && $1 == "update-policy" { key_policy[block[depth]] = 1 }
scope[depth] == "zone" && $1 == "type" {
    zone_type[block[depth]] = $2
}
END {
    if (depth || invalid || acl_depth) exit 1
    for (i=1; i<=zones; i++) {
        id = "zone:" i
        type = zone_type[id]
        if (type ~ /^(forward|stub|static-stub|hint|redirect);$/) continue
        if (type !~ /^(primary|master|secondary|slave);$/) {
            review++
            continue
        }
        if (mode == "update") {
            if (type ~ /^(secondary|slave);$/) {
                effective = effective_policy(i, "allow-update-forwarding")
                if (!effective || effective == "none") forwarding_blocked++
                else if (effective == "any") forwarding_allowed++
                else forwarding_review++
            } else if (key_policy[id]) keys++
            else {
                effective = effective_policy(i, "allow-update")
                if (effective == "any" && !restricted_view[inherited[i]]) broad++
                else if (!effective || effective == "none") blocked++
                else primary_review++
            }
            continue
        }
        effective = effective_policy(i, "allow-transfer")
        if (effective == "any" && !restricted_view[inherited[i]]) broad++
        else if (effective == "none") blocked++
        else review++
    }
    if (mode == "update")
        print broad+0, blocked+0, keys+0, primary_review+0, forwarding_allowed+0, forwarding_blocked+0, forwarding_review+0, review+0
    else print broad+0, blocked+0, review+0
}' 2>/dev/null
    ) || [[ ! "$counts" =~ $format ]]; then
        command_result="BIND 설정 파싱 또는 적용 정책 조회 불가"
        return 0
    fi

    if [[ "$mode" == update ]]; then
        read -r broad blocked keys primary_review forwarded forwarding_blocked forwarding_review review <<< "$counts"
        command_result="주 영역 전체 허용 ${broad}개, 전면 차단 ${blocked}개, 키 정책 ${keys}개, ACL 추가 확인 ${primary_review}개"
        command_result+=$'\n'"보조 영역 전달 허용 ${forwarded}개, 전달 차단 ${forwarding_blocked}개, 전달 ACL 추가 확인 ${forwarding_review}개, 기타 추가 확인 ${review}건"
        return 0
    fi

    read -r broad blocked review <<< "$counts"
    command_result="전체 허용 영역 ${broad}개, 전면 차단 영역 ${blocked}개, 추가 확인 ${review}건"
    if (( broad > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 설정에서 모든 클라이언트에 전송을 허용하는 영역이 있습니다."
    elif (( blocked > 0 && review == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단입니다."
    else
        inspection_summary="영역별 전송 조건과 승인된 보조 서버를 대조하세요."
    fi
}



ITEM_ID="U-51"
ITEM_NAME="DNS 서비스의 취약한 동적 업데이트 설정 금지"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="DNS 서비스의 동적 업데이트를 비활성화함으로써 신뢰할 수 없는 원본으로부터 업데이트를 받아들이는 위험을 차단하기 위함"
GUIDELINE_THREAT="DNS 서버에서 동적 업데이트를 사용할 경우, 악의적인 사용자에 의해 신뢰할 수 없는 데이터가 받아들여질 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DNS 서비스의 동적 업데이트 기능이 비활성화되었거나, 활성화 시 적절한 접근 통제를 수행하고 있는 경우"
GUIDELINE_CRITERIA_BAD="DNS 서비스의 동적 업데이트 기능이 활성화 중이며 적절한 접근 통제를 수행하고 있지 않은 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 일반적으로 동적 업데이트 기능이 필요 없으나 확인 필요함"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_bind_policy update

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
