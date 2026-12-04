#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-54
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : 암호화되지 않은 FTP 서비스 비활성화
# @Description : 암호화되지 않은 FTP 서비스 실행 여부 확인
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

audit_unix_ftp_transport() {
    local platform="$1" etc="$2" file result configs=0

    audit_unix_inet_services "$platform" ftp "$etc/inetd.conf" "$etc/xinetd.d"
    command_executed+=" 및 FTP 제품별 TLS 옵션을 읽기 전용으로 조회"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*(ssl_enable|force_local_logins_ssl|force_local_data_ssl|anonymous_enable|allow_anon_ssl|force_anon_logins_ssl|force_anon_data_ssl)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=/, "", value)
                sub(/^[[:space:]]+/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (value !~ /^(YES|NO)$/ || (key in values && values[key] != value)) values[key]="확인 필요"
                else values[key]=value
            }
            END {
                count=split("ssl_enable force_local_logins_ssl force_local_data_ssl anonymous_enable allow_anon_ssl force_anon_logins_ssl force_anon_data_ssl", keys)
                for (i=1; i<=count; i++)
                    printf "%s%s=%s", (i==1 ? "" : ", "), keys[i], (keys[i] in values ? values[keys[i]] : "미선언")
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"vsftpd ${result}"
        else
            command_result+=$'\n'"vsftpd TLS 설정 조회 불가"
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            tolower($1) == "tlsengine" && tolower($2) == "on" { engine++ }
            tolower($1) == "tlsrequired" {
                if (tolower($2) == "on") required++
                else if (tolower($2) == "off") optional++
                else conditional++
            }
            END {
                printf "TLSEngine On %d건, TLSRequired On %d건, Off %d건, 기타 %d건",
                    engine, required, optional, conditional
            }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"ProFTPD ${result}"
        else
            command_result+=$'\n'"ProFTPD TLS 설정 조회 불가"
        fi
    done

    file="$etc/pure-ftpd/conf/TLS"
    if [[ -e "$file" || -L "$file" ]]; then
        configs=$((configs + 1))
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk 'NF { print $1 }' "$file" 2>/dev/null) &&
           [[ "$result" =~ ^[0-3]$ ]]; then
            command_result+=$'\n'"Pure-FTPd TLS=${result}"
        else
            command_result+=$'\n'"Pure-FTPd TLS 설정 조회 불가"
        fi
    fi

    if [[ "$platform" == AIX && ( -e "$etc/ftpd.cnf" || -L "$etc/ftpd.cnf" ) ]]; then
        configs=$((configs + 1))
        if [[ -f "$etc/ftpd.cnf" ]] && result=$(LC_ALL=C awk '
            $1 ~ /^(SSLv3|TLSv1([.][123])?|CIPHER_LIST)$/ { count++ }
            END { print count+0 }
        ' "$etc/ftpd.cnf" 2>/dev/null); then
            command_result+=$'\n'"AIX ftpd 프로토콜·암호군 설정 ${result}건"
        else
            command_result+=$'\n'"AIX ftpd TLS 설정 조회 불가"
        fi
    fi

    if [[ "$diagnosis_result" != GOOD ]] || (( configs > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="실제 FTP 서비스가 계정 유형별 평문 로그인과 평문 데이터 전송을 차단하는지 확인하세요."
    fi
}

audit_unix_inet_services() {
    local platform="$1" profile="$2" config="$3" xinetd_directory="${4-}"
    local names="rlogin|rsh|rexec|login|shell|exec"
    local smf_names="rsh|rlogin|rexec|shell|exec" description="r 계열 서비스"
    local daemon_names="" socket_protocol="" socket_ports=""
    local xinetd_services=(echo chargen daytime discard time)
    if [[ "$profile" == legacy ]]; then
        names="echo|chargen|daytime|discard|time"
        smf_names="$names"
        description="점검 대상 inet 서비스"
    elif [[ "$profile" == finger ]]; then
        names="finger"
        smf_names="$names"
        description="Finger 서비스"
        daemon_names='(in[.])?fingerd'
    elif [[ "$profile" == tftp-talk ]]; then
        names="tftp|talk|ntalk"
        smf_names="(tftp|talk|ntalk)(/(udp|tcp)6?)?"
        description="tftp·talk·ntalk 서비스"
        daemon_names='(in[.])?(tftpd|talkd|ntalkd)'
        xinetd_services=(tftp talk ntalk)
        socket_protocol="UDP"
        socket_ports="69|517|518"
    elif [[ "$profile" == telnet ]]; then
        names="telnet"
        smf_names="telnet(/tcp6?)?"
        description="Telnet 서비스"
        daemon_names='(in[.])?(telnetd|telnetd[.]ssl|inetutils-telnetd)'
        xinetd_services=(telnet)
        socket_protocol="TCP"
        socket_ports="23"
    elif [[ "$profile" == ftp ]]; then
        names="ftp"
        smf_names="(ftp|vsftpd|proftpd|pure-ftpd|wu-ftpd)(/tcp6?)?"
        description="FTP 서비스"
        daemon_names='(in[.])?(ftpd|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
        xinetd_services=(ftp vsftpd proftpd pure-ftpd wu-ftpd)
        socket_protocol="TCP"
        socket_ports="21|990"
    fi
    local enabled=0 unknown=0 result service
    local metadata_pattern='^([0-9]+):([0-9]+)$'
    command_executed="inetd 설정 조회"

    if [[ "$platform" == Solaris ]] && command -v inetadm >/dev/null 2>&1; then
        command_executed="inetadm으로 SMF 서비스 활성화 설정 조회"
        if result=$(LC_ALL=C inetadm 2>/dev/null | awk -v names="$smf_names" -v profile="$profile" '
            $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1; next }
            NF == 0 { next }
            $3 !~ /^svc:\// { unknown++; next }
            $3 ~ ("^svc:/network/(" names ")(:|$)") ||
            (profile == "r-command" && $3 == "svc:/network/login:rlogin") {
                if ($1 == "enabled") enabled++
                else if ($1 != "disabled") unknown++
            }
            END { if (!header) unknown++; printf "%d:%d", enabled, unknown }
        ') && [[ "$result" =~ $metadata_pattern ]]; then
            enabled="${BASH_REMATCH[1]}"
            unknown="${BASH_REMATCH[2]}"
        else
            unknown=$((unknown + 1))
        fi
    elif result=$(awk -v names="$names" -v profile="$profile" '
        (profile == "finger" || profile == "tftp-talk" || profile == "telnet" || profile == "ftp") { sub(/[[:space:]]+#.*/, "") }
        tolower($1) ~ ("^(" names ")(/(tcp|udp)6?)?$") {
            if (NF < 6 || ((profile == "telnet" || profile == "ftp") && ($2 != "stream" || $3 !~ /^tcp[46]?$/))) unknown++
            else enabled++
        }
        END { printf "%d:%d", enabled, unknown }
    ' "$config" 2>/dev/null) && [[ "$result" =~ $metadata_pattern ]]; then
        enabled="${BASH_REMATCH[1]}"
        unknown="${BASH_REMATCH[2]}"
        if [[ "$platform" == Solaris ]]; then
            case "$(uname -s 2>/dev/null):$(uname -r 2>/dev/null)" in
                SunOS:5.[0-9]) ;;
                *) unknown=$((unknown + 1)) ;;
            esac
        fi
    else
        unknown=$((unknown + 1))
    fi

    local src_services=()
    if [[ "$platform" == AIX ]]; then
        case "$profile" in
            r-command) src_services=(login shell exec) ;;
            finger) src_services=(finger) ;;
            tftp-talk) src_services=(tftp talk ntalk) ;;
            telnet) src_services=(telnet) ;;
            ftp) src_services=(ftp) ;;
        esac
    fi
    if [[ -n "${src_services[0]-}" ]]; then
        command_executed+=" 및 lssrc -t 서비스 상태 조회"
        for service in "${src_services[@]}"; do
            if result=$(LC_ALL=C lssrc -t "$service" 2>/dev/null | awk -v name="$service" '
                $1 == name && $NF == "active" { active=1 }
                $1 == name && $NF == "inoperative" { inactive=1 }
                END { if (active) print "active"; else if (inactive) print "inactive" }
            '); then
                case "$result" in
                    active) enabled=$((enabled + 1)) ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
        done
    fi

    if [[ -n "$xinetd_directory" && ( -e "$xinetd_directory" || -L "$xinetd_directory" ) ]]; then
        command_executed+=" 및 xinetd 설정 조회"
        if [[ ! -d "$xinetd_directory" || ! -r "$xinetd_directory" || ! -x "$xinetd_directory" ]]; then
            unknown=$((unknown + 1))
        else
            for service in "${xinetd_services[@]}"; do
                local file="$xinetd_directory/$service"
                [[ -e "$file" || -L "$file" ]] || continue
                if result=$(awk -F= '
                    { sub(/#.*/, "") }
                    tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ {
                        gsub(/[[:space:]]/, "", $2)
                        print tolower($2)
                    }
                ' "$file" 2>/dev/null); then
                    case "$result" in
                        yes) ;;
                        no) enabled=$((enabled + 1)) ;;
                        *) unknown=$((unknown + 1)) ;;
                    esac
                else
                    unknown=$((unknown + 1))
                fi
            done
        fi
    fi

    if [[ -n "$daemon_names" ]]; then
        command_executed+=" 및 ps -e -o comm= 실행 파일 조회"
        if result=$(LC_ALL=C ps -e -o comm= 2>/dev/null | awk -v names="$daemon_names" '
            {
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
            }
            NF { seen++ }
            $0 ~ ("(^|/)(" names ")$") { active++ }
            END {
                if (!seen) exit 1
                print active + 0
            }
        '); then
            enabled=$((enabled + result))
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$platform" == Solaris && "$profile" == ftp ]]; then
        command_executed+=" 및 svcs로 FTP 서비스 상태 조회"
        if result=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk -v names="$smf_names" '
            $2 ~ /^svc:\// { seen++ }
            $2 ~ ("^svc:/network/(" names ")(:|$)") {
                if ($1 == "online" || $1 == "degraded") active++
                else if ($1 != "disabled") unknown++
            }
            END { if (!seen) exit 1; printf "%d:%d", active, unknown }
        ') && [[ "$result" =~ $metadata_pattern ]]; then
            enabled=$((enabled + BASH_REMATCH[1]))
            unknown=$((unknown + BASH_REMATCH[2]))
        else
            unknown=$((unknown + 1))
        fi
    fi

    local ports=0 port_evidence="조회 불가"
    if [[ -n "$socket_protocol" ]]; then
        command_executed+=" 및 netstat -an ${socket_protocol} 로컬 포트 조회"
        if result=$(count_unix_service_ports "$socket_protocol" "$socket_ports"); then
            ports="$result"
            port_evidence="${ports}건"
        else
            unknown=$((unknown + 1))
        fi
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${description}의 활성화 설정 또는 상태를 확인할 수 없습니다."
    command_result="${description} 활성 근거 ${enabled}건, 확인 불가 ${unknown}건"
    if [[ -n "$socket_protocol" ]]; then
        command_result+=", 대상 ${socket_protocol} 로컬 포트 ${port_evidence}"
    fi
    if (( enabled > 0 )) && [[ "$profile" == ftp ]]; then
        inspection_summary="FTP 서비스의 실제 TLS 강제 정책을 확인하세요."
    elif (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="${description}가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( ports > 0 )); then
        inspection_summary="대상 ${socket_protocol} 포트가 열려 있습니다. 해당 포트를 사용하는 서비스의 실제 종류를 확인하세요."
    elif (( unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 서비스 설정과 상태에 활성화된 ${description}가 없습니다."
    fi
}

count_unix_service_ports() {
    LC_ALL=C netstat -an 2>/dev/null | awk -v protocol="$1" -v numbers="$2" '
        $1 == "Proto" && $2 == "Recv-Q" { seen=1 }
        $1 == protocol ":" { seen=1; protocol_table=1; next }
        /^[[:space:]]*[[:alpha:]]+:/ { protocol_table=0 }
        function target(address) { return address ~ ("[.:](" numbers ")$") }
        $1 ~ ("^" tolower(protocol) "(4|6)?$") {
            seen=1
            if (target($4) && (protocol == "UDP" || $NF == "LISTEN")) ports++
            next
        }
        protocol_table && target($1) && (protocol == "UDP" || $NF == "LISTEN") { ports++ }
        END { if (!seen) exit 1; print ports+0 }
    '
}



ITEM_ID="U-54"
ITEM_NAME="암호화되지 않은 FTP 서비스 비활성화"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="암호화되지 않은 FTP 서비스를 비활성화함으로써 계정 및 중요 정보 유출 방지하기 위함"
GUIDELINE_THREAT="암호화되지 않은 FTP 서비스를 사용할 경우, 데이터가 평문으로 전송되어 비인가자가 스니핑을 통해 계정 및 중요 정보를 외부로 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="암호화되지 않은 FTP 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="암호화되지 않은 FTP 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="암호화되지 않은 FTP 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_ftp_transport Solaris /etc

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
