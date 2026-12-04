#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-28
# ============================================================================
# [점검 항목 상세]
# @ID          : U-45
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 메일 서비스 버전 점검
# @Description : 사용 중인 Sendmail 등 메일 서비스 프로그램의 최신 버전 사용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail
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

ITEM_ID="U-45"; ITEM_NAME="메일 서비스 버전 점검"; SEVERITY="(상)"

GUIDELINE_PURPOSE="메일 서비스 사용 목적 검토 및 취약점이 없는 버전의 사용 유무 점검으로 최적화된 메일 서비스의 운영하기 위함"
GUIDELINE_THREAT="취약점이 발견된 메일 버전의 경우 버퍼 오버 플로우(Buffer Overflow) 공격에 의한 시스템 권한 획득 및 주요 정보 노출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="메일 서비스 버전이 최신 버전인 경우"
GUIDELINE_CRITERIA_BAD="메일 서비스 버전이 최신 버전이 아닌 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 패치 관리 정책을 수립하여 주기적으로 패치 적용 설정"

diagnose() {
    local status="미진단"
    diagnosis_result="unknown"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    # 메일 서비스 버전 확인
    local mail_installed=false
    local mail_info=""
    local mail_version=""

    # Raw command outputs
    local sendmail_cmd_output=""
    local postconf_cmd_output=""
    local exim_cmd_output=""
    local sendmail_svc_output=""
    local postfix_svc_output=""
    local exim_svc_output=""

    # 1) Sendmail 확인
    if command -v sendmail &>/dev/null; then
        mail_installed=true
        sendmail_cmd_output=$(sendmail -d0.4 -bv < /dev/null 2>&1 || echo "Command failed")
        mail_version=$(echo "$sendmail_cmd_output" | grep "Version" | head -1 || echo "Unknown")
        mail_info="${mail_info}Sendmail: ${mail_version}${newline}"
    else
        sendmail_cmd_output="sendmail 명령어 없음"
    fi

    # 2) Postfix 확인
    if command -v postconf &>/dev/null; then
        mail_installed=true
        postconf_cmd_output=$(postconf mail_version 2>/dev/null || echo "Command failed")
        mail_version=$(echo "$postconf_cmd_output" | grep "mail_version" | awk '{print $3}' || echo "Unknown")
        mail_info="${mail_info}Postfix: ${mail_version}${newline}"
    else
        postconf_cmd_output="postconf 명령어 없음"
    fi

    # 3) Exim 확인
    if command -v exim &>/dev/null; then
        mail_installed=true
        exim_cmd_output=$(exim --version 2>&1 || echo "Command failed")
        mail_version=$(echo "$exim_cmd_output" | head -1 || echo "Unknown")
        mail_info="${mail_info}Exim: ${mail_version}${newline}"
    else
        exim_cmd_output="exim 명령어 없음"
    fi

    # 4) 서비스 실행 확인
    if systemctl is-active --quiet sendmail 2>/dev/null; then
        mail_installed=true
        sendmail_svc_output="active"
        mail_info="${mail_info}Sendmail 서비스 실행 중${newline}"
    else
        sendmail_svc_output="inactive or not installed"
    fi

    if systemctl is-active --quiet postfix 2>/dev/null; then
        mail_installed=true
        postfix_svc_output="active"
        mail_info="${mail_info}Postfix 서비스 실행 중${newline}"
    else
        postfix_svc_output="inactive or not installed"
    fi

    if systemctl is-active --quiet exim 2>/dev/null; then
        mail_installed=true
        exim_svc_output="active"
        mail_info="${mail_info}Exim 서비스 실행 중${newline}"
    else
        exim_svc_output="inactive or not installed"
    fi

    # 최종 판정
    if [ "$mail_installed" = false ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기본 명령과 서비스 조회에서 메일 서버를 확인하지 못했습니다. 실제 사용 여부를 확인하세요."
        local cmd_check=$(command -v sendmail postconf exim 2>&1 || echo "No mail commands found")
        local svc_check=$(systemctl is-active --quiet sendmail 2>/dev/null && echo "Sendmail: active" || echo "Sendmail: inactive"; systemctl is-active --quiet postfix 2>/dev/null && echo "Postfix: active" || echo "Postfix: inactive"; systemctl is-active --quiet exim 2>/dev/null && echo "Exim: active" || echo "Exim: inactive")
        command_result="[Command: command -v sendmail postconf exim]${newline}${cmd_check}${newline}${newline}[Command: systemctl is-active mail services]${newline}${svc_check}"
        command_executed="command -v sendmail postconf exim; systemctl is-active --quiet sendmail postfix exim"
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="메일 서비스 설치됨 - 버전 확인 필요: 최신 보안 패치 적용 여부 수동 확인 권장"
        command_result="${mail_info}${newline}${newline}[Sendmail Command Output]${newline}${sendmail_cmd_output}${newline}${newline}[Postfix Command Output]${newline}${postconf_cmd_output}${newline}${newline}[Exim Command Output]${newline}${exim_cmd_output}${newline}${newline}[Service Status]${newline}Sendmail: ${sendmail_svc_output}${newline}Postfix: ${postfix_svc_output}${newline}Exim: ${exim_svc_output}"
        command_executed="sendmail -d0.4 -bv < /dev/null; postconf mail_version; exim --version; systemctl is-active --quiet sendmail postfix exim"
    fi

    local package version missing=0
    local -A installed=() matched=([postfix]=0 [sendmail]=0 [exim]=0)
    local approved="${CIIP_REDHAT_APPROVED_MTA_VERSIONS:-}"
    local approval_available=false
    if [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       awk '
           /^$/ { next }
           /^(postfix|sendmail|exim)=[0-9]+:[0-9A-Za-z.+~_-]+$/ { valid++; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"; then
        approval_available=true
    fi
    for package in postfix sendmail exim; do
        if version="$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' -- "$package" 2>/dev/null)" &&
           [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]]; then
            installed["$package"]=1
            command_result+="${newline}${package}=${version}"
            if [[ "$approval_available" == true ]] && ! grep -Fxq -- "$package=$version" "$approved"; then
                missing=$((missing + 1))
            fi
        fi
    done
    command_executed+="; rpm -q postfix/sendmail/exim"

    if (( ${#installed[@]} > 0 )); then
        local proc_dir executable
        for proc_dir in /proc/[0-9]*; do
            executable="$(readlink "$proc_dir/exe" 2>/dev/null)" || continue
            case "$executable" in
                /usr/libexec/postfix/master) package=postfix ;;
                /usr/sbin/sendmail.sendmail) package=sendmail ;;
                /usr/sbin/exim) package=exim ;;
                *) continue ;;
            esac
            if [[ "${installed[$package]:-}" == 1 && "$proc_dir/exe" -ef "$executable" &&
                  "$(rpm -qf --qf '%{NAME}' -- "$executable" 2>/dev/null)" == "$package" ]]; then
                matched["$package"]=$((matched[$package] + 1))
            fi
        done
        for package in postfix sendmail exim; do
            [[ "${installed[$package]:-}" == 1 ]] || continue
            command_result+="${newline}${package} RPM 실행 파일과 일치하는 프로세스 ${matched[$package]}개"
        done
        command_executed+="; /proc 실행 파일 및 메일 서버 RPM 소유권 확인"
    fi

    command_result+="${newline}승인 목록 사용 ${approval_available}, 불일치 ${missing}개"
    if (( missing > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="기관 승인 목록과 일치하지 않는 메일 서버 RPM 버전이 있습니다."
    fi

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    [ "$EUID" -ne 0 ] && { echo "root 권한이 필요합니다."; exit 1; }
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
