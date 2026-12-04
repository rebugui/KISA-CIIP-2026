#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-62
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 하
# @Title       : 로그인 시 경고 메시지 설정
# @Description : /etc/issue, /etc/issue.net 설정 확인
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

read_unix_warning_file() {
    local file="$1" pattern="$2" result
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        printf '%s' '없음'
    elif [[ ! -f "$file" || ! -r "$file" ]]; then
        printf '%s' '조회 불가'
    elif grep -qiE "$pattern" "$file" 2>/dev/null; then
        printf '%s' '경고 문구 확인'
    else
        result=$?
        if (( result == 1 )); then
            printf '%s' '경고 문구 확인 필요'
        else
            printf '%s' '조회 불가'
        fi
    fi
}

record_unix_auxiliary_banners() {
    local platform="$1" etc="$2" file result exim catalog=""
    local ftp_evidence
    [[ "$platform" != AIX ]] || catalog=/usr/lib/nls/msg/en_US/ftpd.cat
    ftp_evidence=$(
        audit_unix_ftp_banner "$platform" "$etc" "$catalog"
        printf '%s' "$command_result"
    )
    command_result+=$'\n'"${ftp_evidence}"

    for file in "$etc/default/telnetd" "$etc/security/login.cfg"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(banner|herald)[[:space:]]*=/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"${file##*/} BANNER·herald 선언 ${result}건"
        fi
    done
    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            /^O[[:space:]]+SmtpGreetingMessage[[:space:]]*=/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"Sendmail SMTP 인사말 선언 ${result}건"
        fi
    done
    if command -v postconf >/dev/null 2>&1; then
        if result=$(LC_ALL=C postconf -h smtpd_banner 2>/dev/null) && [[ -n "$result" ]]; then
            command_result+=$'\n'"Postfix SMTP 인사말 확인"
        else
            command_result+=$'\n'"Postfix SMTP 인사말 미설정 또는 조회 불가"
        fi
    fi
    if exim=$(command -v exim4 || command -v exim); then
        result=$(read_unix_exim_acl "$exim" smtp_banner)
        command_result+=$'\n'"Exim SMTP 인사말 ${result}"
    fi
    for file in "$etc/named.conf" "$etc/bind/named.conf"; do
        [[ -f "$file" ]] || continue
        if result=$(LC_ALL=C awk '
            $1 == "version" { count++ }
            $1 == "include" { includes++ }
            END { printf "%d건, 포함 지시자 %d건", count, includes }
        ' "$file" 2>/dev/null); then
            command_result+=$'\n'"BIND version 기본 파일 선언 ${result}"
        fi
    done
}

audit_unix_login_banner() {
    local platform="$1" etc="$2" file checker="" candidate issue motd remote banner result
    local ssh="설정 조회 불가" scoped=0 services=0 unknown=0
    local pattern='warning|unauthori[sz]ed|authorized (users|personnel) only|prohibited|경고|무단|접속.?금지'
    local daemons='(in[.])?(telnetd|ftpd)|vsftpd|proftpd|pure-ftpd|sendmail|smtpd|exim|exim4|master|named|named[0-9]+|unbound|dnsmasq|knotd|pdns_server'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로그온 시 실제 표시되는 경고 메시지를 서비스와 접속 조건별로 확인하세요."
    command_executed="로그온 파일, sshd -T, 서비스 프로세스·로컬 포트와 배너 설정 조회"

    issue=$(read_unix_warning_file "$etc/issue" "$pattern")
    motd=$(read_unix_warning_file "$etc/motd" "$pattern")
    remote=$(read_unix_warning_file "$etc/issue.net" "$pattern")
    file="$etc/ssh/sshd_config"
    if ! checker=$(command -v sshd); then
        for candidate in /usr/sbin/sshd /usr/local/sbin/sshd /opt/freeware/sbin/sshd; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -n "$checker" && -f "$file" ]] &&
       banner=$(LC_ALL=C "$checker" -T -f "$file" 2>/dev/null | awk '
           $1 == "banner" { sub(/^[^[:space:]]+[[:space:]]+/, ""); print }
       '); then
        case "$banner" in
            none|"") ssh="배너 미설정" ;;
            *$'\n'*) ssh="배너 해석 불가" ;;
            /*) ssh=$(read_unix_warning_file "$banner" "$pattern") ;;
            *) ssh="배너 해석 불가" ;;
        esac
    fi
    command_result="콘솔 issue ${issue}, motd ${motd}, SSH 배너 ${ssh}, Telnet 후보 issue.net ${remote}"
    if [[ -f "$file" ]]; then
        if result=$(LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            scoped="$result"
        else
            scoped=1
        fi
    fi
    if (( scoped > 0 )); then
        command_result+=$'\n'"SSH Include·Match 적용 범위 확인 필요"
    fi

    if result=$(count_unix_daemons "$daemons"); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    if result=$(count_unix_service_ports TCP '21|23|25|53|465|587|990'); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    if result=$(count_unix_service_ports UDP '53'); then
        services=$((services + result))
    else
        unknown=$((unknown + 1))
    fi
    file="$etc/inetd.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            $1 ~ /^(telnet|ftp|smtp|submission|smtps|domain)(\/(tcp|udp)6?)?$/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            services=$((services + result))
        else
            unknown=$((unknown + 1))
        fi
    fi
    if [[ -e "$etc/xinetd.d" || -L "$etc/xinetd.d" ]]; then
        unknown=$((unknown + 1))
    fi
    command_result+=$'\n'"Telnet·FTP·SMTP·DNS 관련 서비스 근거 ${services}건, 조회 불가 또는 추가 확인 ${unknown}건"
    record_unix_auxiliary_banners "$platform" "$etc"

    if [[ "$issue" == "경고 문구 확인" && "$motd" == "경고 문구 확인" && "$ssh" == "경고 문구 확인" ]] &&
       (( scoped == 0 && services == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 콘솔과 SSH 배너에서 경고 문구가 확인되었고 기타 서비스의 활성 근거가 없습니다."
    fi
}

count_unix_daemons() {
    LC_ALL=C ps -e -o comm 2>/dev/null | awk -v names="$1" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            gsub(/^\[|\]$/, "", name)
            if (name ~ ("^(" names ")$")) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '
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

audit_unix_ftp_banner() {
    local platform="$1" etc="$2" catalog="${3-}" file result kind path
    local inline files usable standard disabled custom uncertain terse host version
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스의 최초 접속 응답에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    command_executed="FTP 기본 설정과 배너 참조 파일 메타데이터 조회"
    command_result=""

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*ftpd_banner[[:space:]]*=[[:space:]]*[^[:space:]]/ { print "inline" }
            /^[[:space:]]*banner_file[[:space:]]*=[[:space:]]*[^[:space:]]/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                print "file " $0
            }
        ' "$file" 2>/dev/null); then
            inline=0 files=0 usable=0
            while IFS=' ' read -r kind path; do
                case "$kind" in
                    inline) inline=$((inline + 1)) ;;
                    file)
                        files=$((files + 1))
                        if [[ "$path" == /* && -f "$path" && -r "$path" && -s "$path" ]]; then
                            usable=$((usable + 1))
                        fi
                        ;;
                esac
            done <<< "$result"
            command_result+="vsftpd 직접 배너 ${inline}건, 배너 파일 지정 ${files}건, 읽을 수 있는 파일 ${usable}건"$'\n'
        else
            command_result+="vsftpd 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            tolower($1) == "serverident" {
                mode=tolower($2)
                if (mode == "off") disabled++
                else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
                else if (mode == "on") custom++
                else unknown++
            }
            END { print standard+0, disabled+0, custom+0, unknown+0 }
        ' "$file" 2>/dev/null); then
            read -r standard disabled custom uncertain <<< "$result"
            command_result+="ProFTPD ServerIdent 기본 On ${standard}건, Off ${disabled}건, 사용자 지정 On ${custom}건, 추가 확인 ${uncertain}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            file="$etc/ftpaccess.ctl"
            if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
                tolower($0) ~ /^[[:space:]]*herald[[:space:]]*:/ { count++ }
                END { print count+0 }
            ' "$file" 2>/dev/null); then
                command_result+="AIX herald 선언 ${result}건"$'\n'
            fi
            if [[ -f "$catalog" ]] && result=$(LC_ALL=C dspcat -g "$catalog" 2>/dev/null | awk '
                index($0, "FTP server (%s) ready.") { count++ }
                END { print count+0 }
            '); then
                command_result+="AIX FTP 카탈로그 기본 템플릿 ${result}건"$'\n'
            else
                command_result+="AIX FTP 카탈로그 조회 불가"$'\n'
            fi
            ;;
        HP-UX|Solaris)
            for file in "$etc/ftpd/ftpaccess" "$etc/ftpaccess"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
                    tolower($1) == "greeting" && tolower($2) == "terse" { terse++ }
                    tolower($1) == "suppresshostname" && tolower($2) == "yes" { host++ }
                    tolower($1) == "suppressversion" && tolower($2) == "yes" { version++ }
                    tolower($1) == "banner" && $2 !~ /^(#|$)/ { banner++ }
                    END { print terse+0, host+0, version+0, banner+0 }
                ' "$file" 2>/dev/null); then
                    read -r terse host version files <<< "$result"
                    command_result+="FTP greeting terse ${terse}건, 호스트명 숨김 ${host}건, 버전 숨김 ${version}건, 배너 파일 지정 ${files}건"$'\n'
                else
                    command_result+="ftpaccess 설정 조회 불가"$'\n'
                fi
            done
            if [[ "$platform" == Solaris && -f "$etc/default/ftpd" ]] &&
               result=$(LC_ALL=C awk '
                   /^[[:space:]]*BANNER[[:space:]]*=/ { count++ }
                   END { print count+0 }
               ' "$etc/default/ftpd" 2>/dev/null); then
                command_result+="Solaris BANNER 선언 ${result}건"$'\n'
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP 배너 설정을 확인하지 못했습니다.}"
}

read_unix_exim_acl() {
    local exim_command="$1" option="$2" result
    local query=("$exim_command" -bP "$option")
    local pattern="^${option}[[:space:]]*=[[:space:]]*([^[:space:]].*)?$"
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 5 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 5 "${query[@]}")
    fi
    if result=$(LC_ALL=C "${query[@]}" 2>/dev/null) && [[ "$result" =~ $pattern ]]; then
        if [[ -n "${BASH_REMATCH[1]-}" ]]; then
            printf '%s\n' '설정됨'
        else
            printf '%s\n' '미설정'
        fi
    else
        printf '%s\n' '조회 불가'
    fi
}



ITEM_ID="U-62"
ITEM_NAME="로그인 시 경고 메시지 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자들에게 서버에 대한 불필요한 정보를 제공하지 않고, 서버 접속 시 관계자만 접속해야한다는 경각심을 심어 주기 위함"
GUIDELINE_THREAT="로그온 시 경고 메시지가 설정되어 있지 않을 경우, 기본 설정 값엔 서버 OS 버전 및 서비스 버전이 비인가자에게 노출되어 해당 정보를 통해 서비스의 취약점을 이용하여 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정된 경우"
GUIDELINE_CRITERIA_BAD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그 온 시 경고 메시지가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="Telnet,FTP,SMTP,DNS 서비스를 사용하는 경우 설정 파일을 통해 로그온 시 경고 메시지 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_login_banner Solaris /etc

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
