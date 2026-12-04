#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-55
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : FTP 계정 Shell 제한
# @Description : FTP 계정의 Shell 제한 설정 여부 확인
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

audit_unix_ftp_accounts() {
    local etc="$1" file result configured="" checked violations uncertain
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 FTP 서비스 계정과 로컬 또는 디렉터리 서비스의 로그인 셸을 확인하세요."
    command_executed="로컬 계정 목록과 vsftpd·ProFTPD의 서비스 계정 매핑 조회"
    command_result="로컬 계정 목록 조회 불가"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*(ftp_username|guest_username|anonymous_enable|guest_enable)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=[[:space:]]*/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (key ~ /_enable$/ && value !~ /^(YES|NO)$/) value="?"
                if (key ~ /_username$/ && value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) value="?"
                if (key in settings && settings[key] != value) value="?"
                settings[key]=value
            }
            END {
                if ("ftp_username" in settings) print settings["ftp_username"]
                else if (settings["anonymous_enable"] == "YES") print "ftp"
                if (settings["anonymous_enable"] == "?" || settings["guest_enable"] == "?") print "?"
                if (settings["guest_enable"] == "YES")
                    print ("guest_username" in settings ? settings["guest_username"] : "ftp")
            }
        ' "$file" 2>/dev/null); then
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            tolower($1) == "include" { print "?" }
            $1 ~ /^<\// {
                if (!depth) { print "?"; next }
                if (anonymous_depth == depth) {
                    if (tolower($1) == "</anonymous>" && account != "") print account
                    else print "?"
                    anonymous_depth=0
                }
                if (conditional[depth]) active_conditions--
                delete conditional[depth]
                depth--
                next
            }
            $1 ~ /^</ {
                depth++
                if (tolower($1) ~ /^<if/) {
                    conditional[depth]=1
                    active_conditions++
                }
                if (tolower($1) == "<anonymous") {
                    anonymous_depth=depth
                    account=(active_conditions ? "?" : "")
                }
                next
            }
            anonymous_depth && tolower($1) == "user" {
                value=$2
                if (value ~ /^"[^"]+"$/) value=substr(value, 2, length(value)-2)
                if (depth != anonymous_depth || value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ ||
                    (account != "" && account != value)) account="?"
                else account=value
            }
            END { if (depth) print "?" }
        ' "$file" 2>/dev/null); then
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    if [[ -f "$etc/passwd" ]] && result=$(LC_ALL=C awk -F: -v configured="$configured" '
        BEGIN {
            candidates["ftp"]=0
            candidates["anonymous"]=0
            count=split(configured, accounts, ",")
            for (i=1; i<=count; i++) {
                if (accounts[i] == "?") unknown++
                else if (accounts[i] != "") candidates[accounts[i]]=1
            }
        }
        $1 in candidates {
            rows[$1]++
            if (NF != 7 || $3 !~ /^[0-9]+$/) invalid[$1]=1
            else shells[$1]=$7
        }
        END {
            for (name in candidates) {
                if (rows[name] > 1 || invalid[name] || (!rows[name] && candidates[name])) unknown++
                else if (rows[name]) {
                    checked++
                    if (shells[name] !~ /^\/(bin|sbin|usr\/bin|usr\/sbin)\/(false|nologin)$/) violations++
                }
            }
            print checked+0, violations+0, unknown+0
        }
    ' "$etc/passwd" 2>/dev/null); then
        read -r checked violations uncertain <<< "$result"
        command_result="확인한 로컬 FTP 계정 ${checked}개, 제한 셸 미설정 ${violations}개, 추가 확인 ${uncertain}건"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 FTP 계정에 로그인 차단 셸이 설정되어 있지 않습니다."
        elif (( checked > 0 && uncertain == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 FTP 계정에 로그인 차단 셸이 설정되어 있습니다."
        fi
    fi
}



ITEM_ID="U-55"
ITEM_NAME="FTP 계정 Shell 제한"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 계정의 쉘을 통한 시스템 접근을 차단하기 위함"
GUIDELINE_THREAT="FTP 기본 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여되어 있지 않은 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 계정에 /bin/false 쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_ftp_accounts /etc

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
