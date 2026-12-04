#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-57
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : Ftpusers 파일 설정
# @Description : ftpusers 파일에 불필요한 계정 제한 설정 여부 확인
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

read_unix_ftp_root_count() {
    local file="$1" format="$2"
    [[ -f "$file" ]] && LC_ALL=C awk -v format="$format" '
        format == "ftpusers" {
            sub(/#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        $0 == "root" { count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null
}

record_unix_ftp_pam_evidence() {
    local etc="$1" service="$2" file rules path count pam_conf matched=0 unresolved=0 observed=0
    for file in "$etc/pam.d/$service" "$etc/pam.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        observed=$((observed + 1))
        pam_conf=0
        [[ "$file" != "$etc/pam.conf" ]] || pam_conf=1
        if [[ -f "$file" ]] && rules=$(LC_ALL=C awk -v service="$service" -v pam_conf="$pam_conf" '
            { sub(/#.*/, "") }
            pam_conf && $1 != service { next }
            {
                offset=pam_conf
                if ($(1+offset) !~ /^(auth|account)$/ ||
                    $(2+offset) !~ /^(required|requisite)$/ ||
                    $(3+offset) !~ /(^|\/)pam_listfile[.]so$/) next
                user=deny=0
                file=""
                for (i=4+offset;i<=NF;i++) {
                    if ($i == "item=user") user=1
                    if ($i == "sense=deny") deny=1
                    if ($i ~ /^file=\//) file=substr($i,6)
                }
                if (user && deny) print (file == "" ? "?" : file)
            }
        ' "$file" 2>/dev/null); then
            while IFS= read -r path; do
                [[ -n "$path" ]] || continue
                if [[ "$path" == /* ]] && count=$(read_unix_ftp_root_count "$path" exact); then
                    if (( count > 0 )); then matched=$((matched + 1)); fi
                else
                    unresolved=$((unresolved + 1))
                fi
            done <<< "$rules"
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if (( observed > 0 )); then
        command_result+="vsftpd PAM 필수 root 차단 목록 ${matched}건, 목록 조회 불가 ${unresolved}건"$'\n'
    else
        command_result+="vsftpd의 기본 경로에서 PAM 정책 조회 불가"$'\n'
    fi
}

audit_unix_ftp_root() {
    local etc="$1" file count info enabled mode path label outcome service
    local no_root yes_root uses ignores
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스가 사용하는 인증 정책에서 root의 접속 차단을 확인하세요."
    command_executed="ftpusers, vsftpd 사용자 목록·PAM, ProFTPD RootLogin 설정 읽기 전용 조회"
    command_result=""

    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers" "$etc/inet/ftpusers"                 "$etc/ftpdusers" "$etc/vsftpd.ftpusers" "$etc/vsftpd/ftpusers"                 "$etc/pure-ftpd/ftpusers" "$etc/proftpd/ftpusers"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if count=$(read_unix_ftp_root_count "$file" ftpusers); then
            command_result+="FTP 차단 파일의 root 항목 ${count}건"$'\n'
        else
            command_result+="FTP 차단 파일 조회 불가"$'\n'
        fi
    done

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ ! -f "$file" ]] || ! info=$(read_unix_vsftpd_userlist "$file" "$etc/vsftpd.user_list"); then
            command_result+="vsftpd 설정 조회 불가"$'\n'
            continue
        fi
        IFS=' ' read -r enabled mode path <<< "$info"
        if [[ "$enabled" == disabled ]]; then
            command_result+="vsftpd 사용자 목록 비활성"$'\n'
        elif [[ "$enabled" == enabled && "$path" == /* ]] && count=$(read_unix_ftp_root_count "$path" exact); then
            if [[ "$mode" == allow ]]; then
                label="허용 목록"
                outcome="차단"
                if (( count > 0 )); then outcome="허용"; fi
            else
                label="차단 목록"
                outcome="미차단"
                if (( count > 0 )); then outcome="차단"; fi
            fi
            command_result+="vsftpd ${label} root 항목 ${count}건, 목록 기준 ${outcome}"$'\n'
        else
            command_result+="vsftpd 사용자 목록 또는 모드 확인 필요"$'\n'
        fi
        if service=$(LC_ALL=C awk '
            /^[[:space:]]*pam_service_name[[:space:]]*=/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                if ($0 !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || (seen && name != $0)) invalid=1
                seen=1
                name=$0
            }
            END { if (invalid) exit 1; print (seen ? name : "ftp") }
        ' "$file" 2>/dev/null); then
            record_unix_ftp_pam_evidence "$etc" "$service"
        else
            command_result+="vsftpd PAM 서비스 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && info=$(LC_ALL=C awk '
            tolower($1) == "rootlogin" && tolower($2) == "off" { no_root++ }
            tolower($1) == "rootlogin" && tolower($2) == "on" { yes_root++ }
            tolower($1) == "useftpusers" && tolower($2) == "on" { uses++ }
            tolower($1) == "useftpusers" && tolower($2) == "off" { ignores++ }
            END { print no_root+0, yes_root+0, uses+0, ignores+0 }
        ' "$file" 2>/dev/null); then
            read -r no_root yes_root uses ignores <<< "$info"
            command_result+="ProFTPD RootLogin Off ${no_root}건, On ${yes_root}건, UseFtpUsers On ${uses}건, Off ${ignores}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP root 접근 제한 설정을 확인하지 못했습니다.}"
}

read_unix_vsftpd_userlist() {
    LC_ALL=C awk -v default_file="$2" '
        /^[[:space:]]*userlist_(enable|deny|file)[[:space:]]*=/ {
            key=$0
            sub(/=.*/, "", key)
            gsub(/[[:space:]]/, "", key)
            value=$0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            if ((key in settings && settings[key] != value) ||
                (key != "userlist_file" && value !~ /^(YES|NO)$/)) invalid[key]=1
            settings[key]=value
        }
        END {
            if (invalid["userlist_enable"]) print "unknown -"
            else if (settings["userlist_enable"] != "YES") print "disabled -"
            else if (invalid["userlist_deny"] || invalid["userlist_file"]) print "unknown -"
            else {
                mode=(settings["userlist_deny"] == "NO" ? "allow" : "deny")
                file=("userlist_file" in settings ? settings["userlist_file"] : default_file)
                print "enabled", mode, file
            }
        }
    ' "$1" 2>/dev/null
}



ITEM_ID="U-57"
ITEM_NAME="Ftpusers 파일 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="root 계정의 FTP 직접 접속을 제한하여 root 비밀번호 정보 노출을 방지하기 위함"
GUIDELINE_THREAT="FTP 서비스에 root 계정으로 접근할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 관리자 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="root 계정 접속을 차단한 경우"
GUIDELINE_CRITERIA_BAD="root 계정 접속을 허용한 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 root 계정으로 직접 접속할 수 없도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_ftp_root /etc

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
