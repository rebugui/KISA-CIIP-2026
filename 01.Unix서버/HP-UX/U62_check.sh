#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-62
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 하
# @Title       : 로그인 시 경고 메시지 설정
# @Description : /etc/issue, /etc/issue.net 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

read_unix_warning_file() {
    local file="$1" pattern="$2" result
    command_read_files "$file"
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        printf '%s' '없음'
    elif [[ ! -f "$file" || ! -r "$file" ]]; then
        printf '%s' '조회 불가'
    elif command_exec grep -qiE "$pattern" "$file" 2>/dev/null; then
        printf '%s' '경고 문구 확인'
    else
        result=$?
        if (( result == 1 )) && [[ -f "$file" && ! -s "$file" ]]; then
            printf '%s' '없음'
        elif (( result == 1 )); then
            printf '%s' '경고 문구 확인 필요'
        else
            printf '%s' '조회 불가'
        fi
    fi
}

record_unix_auxiliary_banners() {
    local platform="$1" etc="$2" file result exim catalog=""
    local ftp_evidence label shown
    [[ "$platform" != AIX ]] || catalog=/usr/lib/nls/msg/en_US/ftpd.cat
    ftp_evidence=$(
        audit_unix_ftp_banner "$platform" "$etc" "$catalog"
        printf '%s' "$command_result"
    )
    command_result+=$'\n'"${ftp_evidence}"

    for file in "$etc/default/telnetd" "$etc/security/login.cfg"; do
        [[ -f "$file" ]] || continue
        label="Telnet BANNER"
        [[ "$file" != "$etc/security/login.cfg" ]] || label="로그인 herald"
        if result=$(command_exec LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(banner|herald)[[:space:]]*=/ {
                print NR "행 " $0 ($0 ~ /=[[:space:]]*$/ ? " (빈 값)" : ""); count++
            }
            END { if (!count) print "선언 없음" }
        ' "$file" 2>/dev/null); then
            result=$(ciip_first_rows "$result")
            command_result+=$'\n'"- $label ($file): ${result//$'\n'/, }"
        else
            command_result+=$'\n'"- $label ($file): 조회 불가"
        fi
    done
    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -f "$file" ]] || continue
        if result=$(command_exec LC_ALL=C awk '
            /^O[[:space:]]+SmtpGreetingMessage[[:space:]]*=/ { row[++count]=NR "행 " $0 }
            END { printf "%d건", count+0; for (i=1; i<=count; i++) printf "\n%s", row[i] }
        ' "$file" 2>/dev/null); then
            result=$(ciip_first_rows "$result" 1)
            command_result+=$'\n'"- Sendmail SmtpGreetingMessage ($file): ${result//$'\n'/, }"
        else
            command_result+=$'\n'"- Sendmail SmtpGreetingMessage ($file): 조회 불가"
        fi
    done
    if command -v postconf >/dev/null 2>&1; then
        if result=$(command_exec LC_ALL=C postconf -h smtpd_banner 2>/dev/null); then
            ciip_display_name shown "$result"
            command_result+=$'\n'"- Postfix smtpd_banner: ${shown:-빈 값}"
        else
            command_result+=$'\n- Postfix smtpd_banner: 조회 불가'
        fi
    fi
    if exim=$(command -v exim4 || command -v exim); then
        result=$(read_unix_exim_acl "$exim" smtp_banner)
        command_result+=$'\n'"- Exim SMTP 인사말: ${result}"
    fi
    for file in "$etc/named.conf" "$etc/bind/named.conf"; do
        [[ -f "$file" ]] || continue
        if result=$(command_exec LC_ALL=C awk '
            $1 == "version" { count++; row[++rows]=NR "행 " $0 }
            $1 == "include" { includes++; row[++rows]=NR "행 " $0 }
            END { printf "%d건, 포함 지시자 %d건", count, includes; for (i=1; i<=rows; i++) printf "\n%s", row[i] }
        ' "$file" 2>/dev/null); then
            result=$(ciip_first_rows "$result" 1)
            command_result+=$'\n'"- BIND version ($file): ${result//$'\n'/, }"
        else
            command_result+=$'\n'"- BIND version ($file): 조회 불가"
        fi
    done
}

audit_unix_login_banner() {
    local platform="$1" etc="$2" file checker="" candidate issue motd remote banner result
    local ssh="설정 조회 불가" scoped=0 services=0 unknown=0 herald=0
    local pattern='unauthori[sz]ed|authori[sz]ed (users?|personnel|access|use) only|prohibited'
    pattern+='|(restricted to|only) authori[sz]ed (users?|personnel|persons?|access|use)([[:space:][:punct:]]|$)|무단|(접속|접근)(을|를)?[[:space:]]*금(지|합)'
    pattern+='|(허가|인가)(된|받은)[[:space:]]*(사용자|관계자)만($|(이)?[[:space:]])|불법.*처벌'
    local daemons='(in[.])?(telnetd|ftpd)|vsftpd|proftpd|pure-ftpd|sendmail|smtpd|exim|exim4|master|named|named[0-9]+|unbound|dnsmasq|knotd|pdns_server'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로그온 시 실제 표시되는 경고 메시지를 서비스와 접속 조건별로 확인하세요."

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
       banner=$(command_exec LC_ALL=C "$checker" -T -f "$file" 2>/dev/null | awk '
           $1 == "banner" { sub(/^[^[:space:]]+[[:space:]]+/, ""); print }
       '); then
        case "$banner" in
            none|"") ssh="배너 미설정" ;;
            *$'\n'*) ssh="배너 해석 불가" ;;
            /*) ssh=$(read_unix_warning_file "$banner" "$pattern") ;;
            *) ssh="배너 해석 불가" ;;
        esac
    fi
    printf -v command_result -- '- 콘솔 issue: %s\n- motd: %s\n- SSH 배너: %s\n- Telnet 후보 issue.net: %s' "$issue" "$motd" "$ssh" "$remote"
    command_read_files "$file"
    if [[ -f "$file" ]]; then
        if result=$(command_exec LC_ALL=C awk '
            tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            scoped="$result"
        else
            scoped=1
        fi
    fi
    if (( scoped > 0 )); then
        command_result+=$'\n'"- SSH Include·Match 적용 범위: 확인 필요"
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
    command_read_files "$file"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            $1 ~ /^(telnet|ftp|smtp|submission|smtps|domain)(\/(tcp|udp)6?)?$/ { count++ }
            $1 ~ /^telnet(\/tcp6?)?$/ && $6 ~ /(^|\/)telnetd$/ {
                sub(/#.*/, "")
                for (i=7; i<NF; i++) if ($i == "-b" && $(i+1) ~ /^\//) print $(i+1)
            }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            local registrations="${result##*$'\n'}" path text shown_path
            services=$((services + registrations))
            if [[ "$result" == *$'\n'* ]]; then
                while IFS= read -r path; do
                    if [[ "$path" == "$etc/issue" ]]; then
                        text=$issue
                    elif [[ -L "$path" ]] || unix_path_blocked "$path"; then
                        text="조회 불가"
                    else
                        text=$(read_unix_warning_file "$path" "$pattern")
                    fi
                    ciip_display_name shown_path "$path"
                    command_result+=$'\n'"- Telnet 배너 ($shown_path): $text"
                done <<< "${result%$'\n'*}"
            fi
        else
            unknown=$((unknown + 1))
        fi
    fi
    if [[ -e "$etc/xinetd.d" || -L "$etc/xinetd.d" ]]; then
        unknown=$((unknown + 1))
    fi
    command_result+=$'\n'"- Telnet·FTP·SMTP·DNS 관련 서비스 근거: ${services}건"
    command_result+=$'\n'"- 조회 불가 또는 추가 확인: ${unknown}건"
    record_unix_auxiliary_banners "$platform" "$etc"

    if [[ "$issue" == "경고 문구 확인" && "$motd" == "경고 문구 확인" && "$ssh" == "경고 문구 확인" ]] &&
       (( scoped == 0 && services == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 콘솔과 SSH 배너에서 경고 문구가 확인되었고 기타 서비스의 활성 근거가 없습니다."
    elif [[ "$issue" == "없음" && "$motd" == "없음" && "$ssh" == "배너 미설정" && "$banner" == none ]] &&
         (( scoped == 0 && services == 0 && unknown == 0 )); then
        # AIX는 login.cfg의 herald가 로그인 경고를 대신할 수 있어 없음이 확인될 때만 취약이다.
        if [[ "$platform" == AIX ]]; then
            file="$etc/security/login.cfg"
            if [[ -f "$file" && -r "$file" ]]; then
                command_exec LC_ALL=C grep -qiE '^[[:space:]]*herald[[:alnum:]_]*[[:space:]]*=' "$file" 2>/dev/null || herald=$?
            fi
        else
            herald=1
        fi
        if (( herald == 1 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="콘솔(issue·motd)과 SSH에 로그인 경고 메시지가 설정되어 있지 않습니다."
        fi
    fi
}







ITEM_ID="U-62"
ITEM_NAME="로그인 시 경고 메시지 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자들에게 서버에 대한 불필요한 정보를 제공하지 않고, 서버 접속 시 관계자만 접속해야한다는 경각심을 심어 주기 위함"
GUIDELINE_THREAT="로그온 시 경고 메시지가 설정되어 있지 않을 경우, 기본 설정 값엔 서버 OS 버전 및 서비스 버전이 비인가자에게 노출되어 해당 정보를 통해 서비스의 취약점을 이용하여 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정된 경우"
GUIDELINE_CRITERIA_BAD="서버 및 Telnet,FTP,SMTP,DNS 서비스에 로그온 시 경고 메시지가 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="Telnet,FTP,SMTP,DNS 서비스를 사용하는 경우 설정 파일을 통해 로그온 시 경고 메시지 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_login_banner HP-UX /etc

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_banners /etc
        unix_ref_telnet /etc
        if ! command -v sshd >/dev/null 2>&1 || [[ ! -f /etc/ssh/sshd_config ]]; then
            unix_ref_file ssh /etc/ssh/sshd_config Banner
            unix_ref_file ssh /opt/ssh/etc/sshd_config Banner
        fi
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
