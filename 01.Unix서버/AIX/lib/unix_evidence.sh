#!/bin/bash
# AIX, HP-UX 및 Solaris의 파일·서비스 설정 증적 수집 함수

# results.sh가 없으면 기록하지 않는다.
declare -F command_none >/dev/null || command_none() { :; }
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

unix_dns_processes() (
    set -o pipefail
    LC_ALL=C UNIX95=1 ps -e -o args= 2>/dev/null | awk "$1"
)

unix_dns_input() {
    # No ps output is inconclusive. A nonempty list with no DNS match is valid.
    local filter='{ if (length($0)) seen=1; name=$1; sub(/^.*\//,"",name) }
        name ~ /^named-(checkconf|checkzone|compilezone|rrchecker|journalprint)$/ { next }
        name ~ /^(named|named[-_][[:alnum:]_.-]+|named[0-9]+|in[.]named|pdns_server(-[[:alnum:]_.-]+)?|pdns_recursor|knotd|nsd|unbound|dnsmasq|coredns)$/
        END { if (!seen) exit 1 }'
    if declare -F command_pipeline >/dev/null; then
        command_pipeline "LC_ALL=C UNIX95=1 ps -e -o args= | awk $(command_quote "$filter")" unix_dns_processes "$filter"
    else
        unix_dns_processes "$filter"
    fi
}

# 존재하지 않는 것으로 보이는 경로가 상위 디렉터리 접근 거부 때문인지 구분한다.
unix_path_blocked() {
    local path="$1"
    while [[ ! -e "$path" && "$path" == /?*/* ]]; do path="${path%/*}"; done
    [[ -d "$path" && ! -x "$path" ]]
}

# ProFTP 설정에서 구역, Umask, Include만 골라 Include를 제자리에 펼친다.
# 출력은 "위치<탭>종류<탭>내용"이다. 두 번째 인자부터는 이 파일을 읽어 들인 상위 파일이다.
unix_proftpd_rows() {
    local file="$1" display rows line kind text parent child IFS=$' \t\n'
    local -a children
    shift
    ciip_display_name display "$file"
    for parent in "$@"; do
        [[ "$file" -ef "$parent" ]] || continue
        printf '%s\tbad\tInclude 순환\n' "$display"
        return 0
    done
    if (( $# > 10 )) || [[ ! -f "$file" || ! -r "$file" ]] || ! rows="$(command_exec LC_ALL=C awk '
            # 주석은 따옴표 밖에서 단어가 #으로 시작할 때만 시작한다.
            function clean(s,    i,c,quoted,before) {
                before=" "
                for (i=1; i<=length(s); i++) {
                    c=substr(s,i,1)
                    if (c == "\"") quoted=!quoted
                    else if (c == "#" && !quoted && before ~ /[[:space:]]/) { s=substr(s,1,i-1); break }
                    before=c
                }
                sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
                return s
            }
            function row(kind,text) { print FNR "\t" kind "\t" text }
            {
                sub(/\r$/, ""); line=clean($0)
                held=joined; joined=(line ~ /\\$/)
                if (held || line == "") next
                name=tolower(line); sub(/[[:space:]].*/, "", name)
                rest=line; if (!sub(/^[^[:space:]]+[[:space:]]+/, "", rest)) rest=""
            }
            name ~ /^</ {
                kind=(name ~ /^<\//) ? "close" : "open"
                sub(/^<\/?/, "", name); sub(/>.*/, "", name)
                row(joined ? "bad" : kind, joined ? "이어진 줄 해석 불가" : name)
                next
            }
            name ~ /^(umask|include)([^[:alnum:]_]|$)/ {
                if (joined) { row("bad", "이어진 줄 해석 불가"); next }
                if (name != "umask" && name != "include") { row("bad", "문법 확인 필요"); next }
                if (name == "include") {
                    if (rest ~ /^"[^"]*"$/) rest=substr(rest, 2, length(rest)-2)
                    else if (rest ~ /[[:space:]"]/) rest=""
                    if (rest ~ /\\/) rest=""
                } else gsub(/[[:space:]]+/, " ", rest)
                row(name, rest)
            }
        ' "$file" 2>/dev/null)"; then
        printf '%s\tbad\t읽기 불가\n' "$display"
        return 0
    fi
    while IFS=$'\t' read -r line kind text; do
        case "$kind" in
            "") ;;
            include)
                [[ "$text" != */ ]] || text+='*'
                [[ ! -d "$text" ]] || text+='/*'
                parent="${text%/*}"
                if [[ "$text" != /* || "$parent" == *[*?[]* || ! -r "${parent:-/}" || ! -x "${parent:-/}" ]] ||
                   [[ "$text" != *[*?[]* && ! -e "$text" && ! -L "$text" ]]; then
                    printf '%s:%s\tbad\tInclude 대상 확인 필요\n' "$display" "$line"
                    continue
                fi
                IFS=""
                children=($text)
                IFS=$' \t\n'
                for child in "${children[@]}"; do
                    # 끊어진 링크도 넘겨 읽지 못한 사실을 남긴다.
                    [[ -f "$child" || -L "$child" ]] || continue
                    unix_proftpd_rows "$child" "$file" "$@"
                done ;;
            *) printf '%s:%s\t%s\t%s\n' "$display" "$line" "$kind" "$text" ;;
        esac
    done <<< "$rows"
}

# vsFTP와 ProFTP의 UMASK를 읽어 ftp_weak, ftp_unknown, ftp_details에 남긴다. 호출하는 쪽이 세 변수를 선언한다.
# 안전한 FTP 설정만으로 시스템 전체를 양호로 볼 수 없으므로 안전한 값은 표시만 한다.
audit_unix_ftp_umask() {
    local etc="$1" file rows kind place value display detail
    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf" "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        ciip_display_name display "$file"
        if [[ ! -e "$file" && ! -L "$file" ]]; then
            unix_path_blocked "$file" || continue
            rows="unknown"$'\t'"$display"$'\t'"접근 거부"
        elif [[ ! -f "$file" || ! -r "$file" ]]; then
            rows="unknown"$'\t'"$display"$'\t'"읽기 불가"
        elif [[ "$file" == */vsftpd.conf ]]; then
            # 같은 설정이 여러 번 나오면 마지막 값이 적용된다. 0으로 시작하지 않는 값은 10진수다.
            rows="$(command_exec LC_ALL=C awk '
                function judge(v,    i,n,base) {
                    base=(v ~ /^0/) ? 8 : 10
                    if (v !~ /^[0-9]+$/ || (base == 8 && v ~ /[89]/) || length(v) > 9) return "unknown"
                    for (i=1; i<=length(v); i++) n=n*base+substr(v,i,1)
                    if (n > 511) return "unknown"
                    return (int(n/2)%2 && int(n/16)%2) ? "safe" : "weak"
                }
                { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
                /^local_umask([^[:alnum:]_]|$)/ {
                    at=FNR
                    sub(/^local_umask[[:space:]]*/, "")
                    if (!sub(/^=[[:space:]]*/, "")) broken=1
                    sub(/[[:space:]]+#.*/, ""); sub(/[[:space:]]+$/, "")
                    last=$0
                }
                END {
                    if (!at) exit
                    note=(last ~ /^[1-9][0-9]*$/) ? ", 10진수" : ""
                    print (broken ? "unknown" : judge(last)) "\t:" at "\t" (last == "" ? "값 없음" : last note)
                }
            ' "$file" 2>/dev/null)" || rows="unknown"$'\t'$'\t'"읽기 불가"
            [[ -z "$rows" ]] || rows="${rows%%$'\t'*}"$'\t'"$display${rows#*$'\t'}"
        else
            rows="$(unix_proftpd_rows "$file" | LC_ALL=C awk -F '\t' '
                function judge(v) {
                    if (v !~ /^[0-7]+$/ || length(v) > 4 || (length(v) == 4 && v !~ /^0/)) return "unknown"
                    return v ~ /[2367][2367]$/ ? "safe" : "weak"
                }
                BEGIN { zone=0; depth=0; conditional=0 }
                $2 == "bad" { print "unknown\t" $1 "\t" $3 }
                # 조건 블록(<IfModule> 등)은 별도 구역이 아니라 바깥 구역의 값을 조건에 따라 바꾼다.
                $2 == "open" {
                    block[++depth]=$3; outer[depth]=zone; opened[depth]=$1
                    if ($3 ~ /^if/) conditional++
                    else zone=++zones
                }
                $2 == "close" {
                    if (!depth || block[depth] != $3) { print "unknown\t" $1 "\t블록 짝 확인 필요"; next }
                    if ($3 ~ /^if/) conditional--
                    zone=outer[depth--]
                }
                $2 == "umask" {
                    n++; place[n]=$1; text[n]=$3; in_zone[n]=zone
                    count=split($3, part, /[[:space:]]+/)
                    first=judge(part[1]); second=(count > 1) ? judge(part[2]) : first
                    if (count < 1 || count > 2 || first == "unknown" || second == "unknown") state[n]="unknown"
                    else if (first == "safe" && second == "safe") { state[n]="safe"; safe_zone[zone]=1 }
                    else state[n]=conditional ? "unknown" : "weak"
                }
                END {
                    for (; depth > 0; depth--) print "unknown\t" opened[depth] "\t블록 짝 확인 필요"
                    for (i=1; i<=n; i++) {
                        if (state[i] == "weak" && (in_zone[i] in safe_zone)) state[i]="unknown"
                        print state[i] "\t" place[i] "\t" (text[i] == "" ? "값 없음" : text[i])
                    }
                }
            ' 2>/dev/null)" || rows="unknown"$'\t'"$display"$'\t'"읽기 불가"
        fi
        if [[ -z "$rows" ]]; then
            ftp_details+=$'\n'"- FTP UMASK: $display 설정 없음 (제품 기본값 적용)"
            continue
        fi
        while IFS=$'\t' read -r kind place value; do
            case "$kind" in
                safe) detail="- FTP UMASK 차단: $place ($value)" ;;
                weak) detail="- FTP UMASK 미차단: $place ($value)"; ftp_weak=$((ftp_weak + 1)) ;;
                *) detail="- FTP UMASK 확인 불가: $place ($value)"; ftp_unknown=$((ftp_unknown + 1)) ;;
            esac
            # 같은 파일을 여러 곳에서 읽어도 한 번만 표시한다.
            [[ "$ftp_details"$'\n' == *$'\n'"$detail"$'\n'* ]] || ftp_details+=$'\n'"$detail"
        done <<< "$rows"
    done
}

unix_access_ls_flags() {
    if [[ "$(command_exec uname -s)" == AIX ]]; then
        printf '%s\n' -eldnL
    else
        printf '%s\n' -ldnL
    fi
}

unix_file_has_standard_access() {
    local file="$1" ls_flags="$2" listing permissions
    listing="$(command_exec LC_ALL=C ls "$ls_flags" "$file" 2>/dev/null)" || return 1
    read -r permissions _ <<< "$listing"
    [[ "$permissions" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.-]?$ ]]
}

# 음수 UID(HP-UX nobody의 -2)는 부호 없는 32비트 값으로 바꾸고, 나머지는 10진수로 읽어 변수에 넣는다.
unix_uid_number() {
    if [[ "$2" == -* ]]; then
        printf -v "$1" '%s' "$(( (4294967296 - 10#${2#-}) % 4294967296 ))"
    else
        printf -v "$1" '%s' "$(( 10#$2 ))"
    fi
}

# 소유자 UID는 ls가 표시한 그대로 넘긴다. HP-UX에서는 음수일 수 있다.
read_unix_file_metadata() {
    local file="$1" metadata mask uid links rest index flags=0
    [[ -f "$file" ]] && metadata=$(command_exec LC_ALL=C ls -ldnL "$file" 2>/dev/null) || return 1
    read -r mask links uid rest <<< "$metadata"
    [[ "$mask" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-] && "$uid" =~ ^-?[0-9]+$ ]] || return 1
    for ((index=1; index<=9; index++)); do
        case "${mask:index:1}" in
            r|w|x|s|t) flags=$((flags | (1 << (9 - index)))) ;;
        esac
    done
    [[ "${mask:3:1}" == [sS] ]] && flags=$((flags | 04000))
    [[ "${mask:6:1}" == [sS] ]] && flags=$((flags | 02000))
    [[ "${mask:9:1}" == [tT] ]] && flags=$((flags | 01000))
    printf '%04o:%s\n' "$flags" "$uid"
}

audit_unix_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}" metadata mode uid
    local owner_allowed=false
    diagnosis_result="MANUAL"
    status="수동진단"
    command_executed=""
    if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):(-?[0-9]+)$ ]]; then
        inspection_summary="파일 소유자와 권한을 확인할 수 없습니다."
        command_result="- 점검 대상: $file"$'\n'"- 소유자·권한: 확인 불가"
        command_none "$file 경로에서 일반 파일을 확인하지 못함"
        return
    fi

    mode="${BASH_REMATCH[1]}" uid="${BASH_REMATCH[2]}"
    command_result="- 점검 대상: $file"$'\n'"- 권한: $mode"$'\n'"- 소유자 UID: $uid"
    if [[ "$uid" == 0 ]] ||
       { [[ "$allow_service_owners" == true ]] &&
         [[ "$uid" == "$(command_exec id -u bin 2>/dev/null)" || "$uid" == "$(command_exec id -u sys 2>/dev/null)" ]]; }; then
        owner_allowed=true
    fi
    if [[ "$owner_allowed" == false && "$allow_service_owners" == true ]] && (( (8#$mode & ~8#$allowed) == 0 )) &&
       { ! command_exec id -u bin >/dev/null 2>&1 || ! command_exec id -u sys >/dev/null 2>&1; }; then
        inspection_summary="bin·sys 계정의 UID를 조회할 수 없어 소유자를 확인하지 못했습니다."
        command_result+=$'\n'"- bin·sys UID: 조회 실패"
    elif [[ "$owner_allowed" == false ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="파일 소유자 또는 권한이 기준을 충족하지 않습니다."
    elif unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="파일 소유자와 권한이 기준을 충족합니다."
    else
        inspection_summary="파일의 확장 권한 또는 메타데이터 조회 상태를 확인하세요."
        command_result+=$'\n'"- 확장 권한: 추가 확인 필요"
    fi
}

audit_unix_config_files() {
    local allowed="$1" allow_service_owners="$2"
    shift 2
    local file evidence="" checked=0 violations=0 unknown=0
    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" "$allowed" "$allow_service_owners"
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) violations=$((violations + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="$command_result"$'\n'
    done

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="서비스 사용 여부와 실제 설정 경로의 소유자 및 권한을 확인하세요."
    command_executed=""
    command_result="${evidence%$'\n'}"
    if [[ -z "$evidence" ]]; then
        command_result="- 점검 대상: $*"$'\n'"- 확인된 설정 파일: 0개"
        command_none "점검 경로에서 설정 파일을 확인하지 못함 ($*)"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="소유자 또는 권한 기준을 충족하지 않는 설정 파일이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 설정 파일이 소유자와 권한 기준을 충족합니다."
    fi
}

record_unix_filter_output() {
    local label="$1" lines
    shift
    if lines=$(command_exec LC_ALL=C "$@" 2>/dev/null | awk '/[^[:space:]]/ { n++ } END { print n+0 }'); then
        command_result+="- $label: 출력 ${lines}줄"$'\n'
    else
        command_result+="- $label: 조회 불가"$'\n'
    fi
}

record_unix_native_filter_evidence() {
    local platform="$1"
    case "$platform" in
        AIX)
            record_unix_filter_output "IP Security IPv4 활성 목록" lsfilt -v 4 -a
            record_unix_filter_output "IP Security IPv6 활성 목록" lsfilt -v 6 -a
            ;;
        HP-UX)
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
        Solaris)
            record_unix_filter_output "PF 기본 규칙 목록" pfctl -sr
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
    esac
}

audit_unix_inet_services() {
    local platform="$1" profile="$2" config="$3" xinetd_directory="${4-}"
    local names="rlogin|rsh|rexec|login|shell|exec"
    local smf_names="rsh|rlogin|rexec|shell|exec" description="r 계열 서비스"
    local daemon_names="" socket_protocol="" socket_ports=""
    local xinetd_services=(echo chargen daytime discard time)
    if [[ "$profile" == r-command ]]; then
        xinetd_services=(rlogin rsh rexec login shell exec rsync)
        daemon_names='(in[.])?(rlogind|rshd|remshd|rexecd)'
        socket_protocol="TCP"
        socket_ports="512|513|514"
    fi
    if [[ "$profile" == legacy ]]; then
        names="echo|chargen|daytime|discard|time"
        smf_names="$names"
        description="점검 대상 inet 서비스"
        socket_protocol="TCP UDP"
        socket_ports="7|9|13|19|37"
    elif [[ "$profile" == finger ]]; then
        names="finger"
        smf_names="$names"
        description="Finger 서비스"
        daemon_names='(in[.])?fingerd'
        socket_protocol="TCP"
        socket_ports="79"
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
    local enabled=0 unknown=0 result service details="" protocol
    local metadata_pattern='^([0-9]+):([0-9]+)$'
    command_executed=""

    if [[ "$platform" == Solaris ]] && command -v inetadm >/dev/null 2>&1; then
        if result=$(command_exec LC_ALL=C inetadm 2>/dev/null | awk -v names="$smf_names" -v profile="$profile" '
            $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1; next }
            NF == 0 { next }
            $3 !~ /^svc:\// { unknown++; next }
            $3 ~ ("^svc:/network/(" names ")(:|$)") ||
            (profile == "r-command" && $3 == "svc:/network/login:rlogin") {
                if ($1 == "enabled") enabled++
                else if ($1 != "disabled") unknown++
                if ($1 != "disabled") list=list "\n  - inetadm: " $3 " (" $1 " " $2 ")"
            }
            END { if (!header) unknown++; printf "%d:%d%s", enabled, unknown, list }
        ') && [[ "${result%%$'\n'*}" =~ $metadata_pattern ]]; then
            enabled="${BASH_REMATCH[1]}"
            unknown="${BASH_REMATCH[2]}"
            [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
        else
            unknown=$((unknown + 1))
        fi
    elif result=$(command_exec awk -v names="$names" -v profile="$profile" '
        (profile == "finger" || profile == "tftp-talk" || profile == "telnet" || profile == "ftp") { sub(/[[:space:]]+#.*/, "") }
        tolower($1) ~ ("^(" names ")(/(tcp|udp)6?)?$") {
            if (NF < 6 || ((profile == "telnet" || profile == "ftp") && ($2 != "stream" || $3 !~ /^tcp[46]?$/))) unknown++
            else enabled++
            list=list "\n  - inetd.conf:" NR "행: " $1
        }
        END { printf "%d:%d%s", enabled, unknown, list }
    ' "$config" 2>/dev/null) && [[ "${result%%$'\n'*}" =~ $metadata_pattern ]]; then
        enabled="${BASH_REMATCH[1]}"
        unknown="${BASH_REMATCH[2]}"
        [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
        if [[ "$platform" == Solaris ]]; then
            case "$(command_exec uname -s 2>/dev/null):$(command_exec uname -r 2>/dev/null)" in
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
        for service in "${src_services[@]}"; do
            if result=$(command_exec LC_ALL=C lssrc -t "$service" 2>/dev/null | awk -v name="$service" '
                $1 == name && $NF == "active" { active=1 }
                $1 == name && $NF == "inoperative" { inactive=1 }
                END { if (active) print "active"; else if (inactive) print "inactive" }
            '); then
                case "$result" in
                    active) enabled=$((enabled + 1)); details+=$'\n'"  - SRC: $service (active)" ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
        done
    fi

    local defaults_file="${xinetd_directory%/*}/xinetd.conf"
    if [[ -n "$xinetd_directory" &&
          ( -e "$xinetd_directory" || -L "$xinetd_directory" || -e "$defaults_file" || -L "$defaults_file" ) ]]; then
        if [[ ( -e "$xinetd_directory" || -L "$xinetd_directory" ) &&
              ( ! -d "$xinetd_directory" || ! -r "$xinetd_directory" || ! -x "$xinetd_directory" ) ]]; then
            unknown=$((unknown + 1))
        else
            # Telnet: xinetd 프로세스가 없음을 확인하면 남은 설정은 활성 근거로 세지 않는다.
            local xinetd_stopped=false processes=""
            if [[ "$profile" == telnet ]] &&
               processes=$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) && [[ -n "$processes" ]] &&
               awk '{
                   sub(/^[[:space:]]+/, "")
                   sub(/[[:space:]]+$/, "")
                   sub(/^.*\//, "")
                   if (length($0)) seen=1
                   if ($0 == "xinetd") found=1
               } END { exit (!seen || found) }' <<< "$processes"; then
                xinetd_stopped=true
            fi
            # 서비스는 xinetd.conf 본문이나 include·includedir로 읽는 다른 경로에도 적을 수 있다.
            local file names_list="${xinetd_services[*]}" index=0 kind included name known=$'\n'"$xinetd_directory"$'\n'
            local -a xinetd_files=()
            if [[ "$xinetd_stopped" == false ]]; then
                xinetd_files=("$defaults_file")
                # xinetd는 디렉터리에서 이름에 '.'이 있거나 '~'로 끝나는 파일을 읽지 않는다.
                for name in "$xinetd_directory"/*; do
                    case "${name##*/}" in *.*|*~) ;; *) xinetd_files+=("$name") ;; esac
                done
            fi
            while (( index < ${#xinetd_files[@]} )); do
                file="${xinetd_files[index]}"
                index=$((index + 1))
                [[ -f "$file" ]] || continue
                (( index <= 1000 )) || { unknown=$((unknown + 1)); break; }
                while read -r kind included; do
                    [[ "$included" == /* && "$known" != *$'\n'"$included"$'\n'* ]] || continue
                    known+="$included"$'\n'
                    if [[ "$kind" == include ]]; then
                        case " ${xinetd_files[*]} " in *" $included "*) continue ;; esac
                        ! unix_path_blocked "$included" || unknown=$((unknown + 1))
                        xinetd_files+=("$included")
                    elif [[ -d "$included" && -r "$included" && -x "$included" ]]; then
                        for name in "$included"/*; do
                            case "${name##*/}" in *.*|*~) ;; *) xinetd_files+=("$name") ;; esac
                        done
                    elif [[ -e "$included" ]] || unix_path_blocked "$included"; then
                        unknown=$((unknown + 1))
                    fi
                done < <(command_exec awk '$1 == "include" || $1 == "includedir" { sub(/\/+$/, "", $2); print $1, $2 }' "$file" 2>/dev/null)
            done
            # defaults의 disabled·enabled 목록이 서비스를 끌 수 있으면 disable = no만으로 활성으로 세지 않는다.
            local defaults_review=false
            for file in ${xinetd_files[@]+"${xinetd_files[@]}"}; do
                # 폴더와 끊긴 링크는 xinetd가 읽지 않는다. 아래에서 조회 불가로 센다.
                [[ "$profile" == telnet && ( -f "$file" || ( "$file" == "$defaults_file" && ( -e "$file" || -L "$file" ) ) ) ]] || continue
                # 목록은 보통 xinetd.conf에 두므로, xinetd.d의 파일을 읽지 못한 것만으로 목록이 있다고 보지 않는다.
                [[ -r "$file" || "${file%/*}" != "$xinetd_directory" ]] || continue
                if ! result=$(command_exec awk '
                    { sub(/#.*/, "") }
                    tolower($0) ~ /^[[:space:]]*(disabled|enabled)[[:space:]]*[-+]?=/ { found=1 }
                    END { print found+0 }
                ' "$file" 2>/dev/null) || [[ "$result" != 0 ]]; then
                    defaults_review=true
                    ciip_display_name protocol "$file"
                    details+=$'\n'"  - xinetd: $protocol (disabled·enabled 목록 확인 필요)"
                fi
            done
            for file in ${xinetd_files[@]+"${xinetd_files[@]}"}; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(command_exec awk -v names="$names_list" -v base="${file##*/}" '
                    BEGIN { n=split(names, list, " "); for (i=1; i<=n; i++) wanted[list[i]]=1 }
                    function close_block() {
                        if (current in wanted) print (state == "" ? "?" : state)
                        current=""; state=""
                    }
                    { sub(/#.*/, "") }
                    $1 == "service" { close_block(); current=tolower($2); blocks++; next }
                    $1 ~ /^}/ { close_block(); next }
                    tolower($0) ~ /^[[:space:]]*disable[[:space:]]*=/ {
                        value=$0
                        sub(/^[^=]*=/, "", value)
                        gsub(/[[:space:]]/, "", value)
                        state=(state == "" || state == tolower(value)) ? tolower(value) : "?"
                        if (!blocks) loose=state
                    }
                    END {
                        close_block()
                        # service 줄이 없는 조각 파일은 파일 이름이 서비스 이름일 때만 해석한다.
                        if (!blocks && (base in wanted)) print (loose == "" ? "?" : loose)
                    }
                ' "$file" 2>/dev/null); then
                    local state_line
                    while IFS= read -r state_line; do
                        case "$state_line" in
                            ""|yes) continue ;;
                            # Telnet 외에는 defaults 목록과 xinetd 실행 여부를 보지 않으므로 xinetd.d 밖의 서비스는 확인 대상으로 둔다.
                            no) if [[ "$defaults_review" == true || ( "${file%/*}" != "$xinetd_directory" && "$profile" != telnet ) ]]; then unknown=$((unknown + 1)); else enabled=$((enabled + 1)); fi ;;
                            *) unknown=$((unknown + 1)) ;;
                        esac
                        ciip_display_name protocol "$file"
                        details+=$'\n'"  - xinetd: $protocol (disable = $state_line)"
                    done <<< "$result"
                else
                    unknown=$((unknown + 1))
                fi
            done
        fi
    fi

    if [[ -n "$daemon_names" ]]; then
        if result=$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null | awk -v names="$daemon_names" -v uid="$EUID" '
            {
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
            }
            NF { seen++ }
            /(^|\/)init$/ { init=1 }
            $0 ~ ("(^|/)(" names ")$") { active++; if (!shown[$0]++) list=list "\n  - 실행 중인 프로세스: " $0 }
            END {
                # 일반 계정에 init도 대상도 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
                if (!seen || (uid != 0 && !init && !active)) exit 1
                printf "%d%s", active, list
            }
        '); then
            enabled=$((enabled + ${result%%$'\n'*}))
            [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$platform" == Solaris && "$profile" == ftp ]]; then
        if result=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk -v names="$smf_names" '
            $2 ~ /^svc:\// { seen++ }
            $2 ~ ("^svc:/network/(" names ")(:|$)") {
                if ($1 == "online" || $1 == "degraded") active++
                else if ($1 != "disabled") unknown++
                if ($1 != "disabled") list=list "\n  - SMF: " $2 " (" $1 ")"
            }
            END { if (!seen) exit 1; printf "%d:%d%s", active, unknown, list }
        ') && [[ "${result%%$'\n'*}" =~ $metadata_pattern ]]; then
            [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
            [[ "${result%%$'\n'*}" =~ $metadata_pattern ]]
            enabled=$((enabled + BASH_REMATCH[1]))
            unknown=$((unknown + BASH_REMATCH[2]))
        else
            unknown=$((unknown + 1))
        fi
    fi

    local ports=0 port_evidence=""
    for protocol in $socket_protocol; do
        if result=$(count_unix_service_ports "$protocol" "$socket_ports"); then
            ports=$((ports + result))
            port_evidence+=$'\n'"- 대상 ${protocol} 로컬 포트: ${result}건 (${socket_ports//|/·})"
        else
            unknown=$((unknown + 1))
            port_evidence+=$'\n'"- 대상 ${protocol} 로컬 포트: 조회 불가"
        fi
    done

    local review=0 review_note="" processes_list=""
    if [[ "$profile" == r-command ]]; then
        if [[ "$platform" == Solaris ]] && command -v inetadm >/dev/null 2>&1; then
            if result=$(command_exec LC_ALL=C inetadm 2>/dev/null | awk '
                $1 == "enabled" && $3 ~ /^svc:\/network\/rsync([\/:]|$)/ { count++ } END { print count+0 }
            '); then review="$result"; else unknown=$((unknown + 1)); fi
        elif [[ -f "$config" ]] && result=$(command_exec awk '
            { sub(/#.*/, "") } tolower($1) == "rsync" { count++ } END { print count+0 }
        ' "$config" 2>/dev/null); then
            review="$result"
        fi
        (( review == 0 )) || review_note="rsync 서비스가 활성 상태입니다. 업무상 필요 여부와 접근 통제를 확인하세요."
    elif [[ "$profile" == legacy ]]; then
        if processes_list=$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) && [[ -n "$processes_list" ]]; then
            processes_list=$(awk '{ sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); sub(/^.*\//, ""); print }' <<< "$processes_list")
            review=$(awk '/^(snmpd|snmpdx|snmpdm|snmpdv3(e|ne)?|named)$/ { count++ } END { print count+0 }' <<< "$processes_list")
            if (( EUID != 0 && review == 0 )) && ! grep '^init$' <<< "$processes_list" >/dev/null; then
                unknown=$((unknown + 1))
            fi
            (( review == 0 )) || review_note="SNMP·DNS 서비스가 실행 중입니다. 업무상 필요한 서비스인지 확인하세요."
            if grep -E '^(ntpd|xntpd|chronyd)$' <<< "$processes_list" >/dev/null 2>&1; then
                review_note+=" (NTP 데몬 실행 중: 시각 동기화 필요 여부는 별도 확인)"
            fi
        else
            unknown=$((unknown + 1))
        fi
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${description}의 활성화 설정 또는 상태를 확인할 수 없습니다."
    command_result="- 점검 대상: ${description#점검 대상 }"$'\n'"- 활성 근거: ${enabled}건${details}"$'\n'"- 확인 불가: ${unknown}건${port_evidence}"
    if (( enabled > 0 )) && [[ "$profile" == ftp ]]; then
        inspection_summary="FTP 서비스의 실제 TLS 강제 정책을 확인하세요."
    elif (( enabled > 0 )) && [[ "$profile" == r-command ]]; then
        inspection_summary="r 계열 서비스가 활성 상태이거나 등록되어 있습니다. 업무상 필요한 서비스인지와 접근 통제를 확인하세요."
    elif (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="${description}가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( ports > 0 )); then
        inspection_summary="대상 ${socket_protocol/ /·} 포트가 열려 있습니다. 해당 포트를 사용하는 서비스의 실제 종류를 확인하세요."
    elif (( review > 0 )); then
        inspection_summary="$review_note"
    elif (( unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 서비스 설정과 상태에 활성화된 ${description}가 없습니다.${review_note}"
    fi
    [[ -z "$review_note" ]] || command_result+=$'\n'"- 추가 확인: $review_note"
}

count_unix_service_ports() {
    # 셋째 인자가 skip이면 루프백 수신을 세지 않는다.
    command_exec LC_ALL=C netstat -an 2>/dev/null | awk -v protocol="$1" -v numbers="$2" -v loopback="${3-}" '
        $1 == "Proto" && $2 == "Recv-Q" { seen=1 }
        $1 == protocol ":" { seen=1; protocol_table=1; next }
        /^[[:space:]]*[[:alpha:]]+:/ { protocol_table=0 }
        function target(address) {
            if (loopback == "skip" && address ~ /^(127[.]|::1[.:]|localhost[.:])/) return 0
            return address ~ ("[.:](" numbers ")$")
        }
        $1 ~ ("^" tolower(protocol) "(4|6)?$") {
            seen=1
            if (target($4) && (protocol == "UDP" || $NF == "LISTEN")) ports++
            next
        }
        protocol_table && target($1) && (protocol == "UDP" || $NF == "LISTEN") { ports++ }
        END { if (!seen) exit 1; print ports+0 }
    '
}

# 둘째 인자가 details면 첫 줄의 건수 뒤에 찾은 프로세스 이름을 한 줄씩 붙인다.
# 일반 계정에 init도 대상도 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이므로 조회 실패로 본다.
count_unix_daemons() {
    command_exec LC_ALL=C UNIX95=1 ps -e -o comm 2>/dev/null | awk -v names="$1" -v details="${2-}" -v uid="$EUID" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            gsub(/^\[|\]$/, "", name)
            if (name == "init") init=1
            if (name ~ ("^(" names ")$")) { count++; if (details == "details") list=list "\n- 프로세스: " name }
        }
        END { if (!seen || (uid != 0 && !init && !count)) exit 1; print (count+0) list }
    '
}

read_unix_startup_switch() {
    command_exec LC_ALL=C awk -v name="$2" '
        { sub(/#.*/, "") }
        $0 ~ ("^[[:space:]]*(export[[:space:]]+)?" name "=") {
            sub(/^[^=]*=/, "")
            sub(/[[:space:]]+$/, "")
            if ($0 == "0") disabled++
            else if ($0 == "1") enabled++
            else invalid++
        }
        END {
            if (invalid || (enabled && disabled)) print "unknown"
            else if (enabled) print "enabled"
            else if (disabled) print "disabled"
        }
    ' "$1" 2>/dev/null
}

read_sendmail_privacy_policy() {
    command_exec LC_ALL=C awk -v purpose="$2" '
        function inspect(    value, options, count, i, qrun, expn, vrfy, current) {
            if (!collect) return
            value = tolower(line)
            if (value ~ /[^a-z0-9,[:space:]]/) {
                uncertain++
                return
            }
            count = split(value, options, /[,[:space:]]+/)
            for (i=1; i<=count; i++) {
                if (options[i] == "restrictqrun") qrun=1
                if (options[i] == "noexpn" || options[i] == "goaway") expn=1
                if (options[i] == "novrfy" || options[i] == "goaway") vrfy=1
            }
            if (purpose == "queue") current = qrun ? "restricted" : "open"
            else current = sprintf("noexpn=%d, novrfy=%d", expn, vrfy)
            if (state != "" && state != current) uncertain++
            state = current
        }
        /^[[:space:]]/ && collect { line = line " " $0; next }
        {
            inspect()
            collect = 0
            if (substr($0, 1, 1) == "O" && tolower($0) ~ /^o[[:space:]]+privacyoptions[[:space:]]*=/) {
                line = $0
                sub(/^[^=]*=/, "", line)
                collect = 1
            } else if ($0 ~ /^Op/) {
                line = substr($0, 3)
                collect = 1
            } else if (tolower($0) ~ /^[[:space:]]*o[[:space:]]+privacyoptions([[:space:]]|=|$)/) {
                uncertain++
            }
        }
        END {
            inspect()
            if (uncertain) print "unknown"
            else if (state != "") print state
            else if (purpose == "queue") print "open"
            else print "noexpn=0, novrfy=0"
        }
    ' "$1" 2>/dev/null
}

read_unix_exim_acl() {
    local exim_command="$1" option="$2" result
    local query=("$exim_command" -bP "$option")
    local pattern="^${option}[[:space:]]*=[[:space:]]*([^[:space:]].*)?$"
    if result=$(command_exec LC_ALL=C "${query[@]}" 2>/dev/null) && [[ "$result" =~ $pattern ]]; then
        if [[ -n "${BASH_REMATCH[1]-}" ]]; then
            printf '%s\n' '설정됨'
        else
            printf '%s\n' '미설정'
        fi
    else
        printf '%s\n' '조회 불가'
    fi
}

audit_unix_bind_policy() {
    local mode="$1"
    local config="${CIIP_BIND_CONFIG:-}" candidate checker="" counts
    local unreadable_candidate=""
    local matches=0 broad blocked review keys primary_review forwarded forwarding_blocked forwarding_review
    local format='^([0-9]+[[:space:]]){2}[0-9]+$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로와 영역별 전송 제한을 확인하세요."
    command_executed=""
    command_result=""
    if [[ "$mode" == update ]]; then
        format='^([0-9]+[[:space:]]){7}[0-9]+$'
        inspection_summary="실제 DNS 서비스의 동적 업데이트 범위와 키·주 서버 승인 정책을 대조하세요."
    fi

    local named_state="" named_args="" process_scope="" other_dns=""
    if named_args=$(unix_dns_input); then
        process_scope=$(awk '
            { name=$1; sub(/^.*\//, "", name) }
            name ~ /^named-(checkconf|checkzone|compilezone|rrchecker|journalprint)$/ { next }
            name != "named" {
                if (name ~ /^(named[-_][[:alnum:]_.-]+|named[0-9]+|in[.]named|pdns_server(-[[:alnum:]_.-]+)?|pdns_recursor|knotd|nsd|unbound|dnsmasq|coredns)$/ && !seen[name]++)
                    other=other (other == "" ? "" : ", ") name
                next
            }
            {
                running++; path="default"
                for (i=2; i<=NF; i++) {
                    if ($i ~ /^-t/) path="unknown"
                    else if ($i == "-c") { if (path != "unknown") path=$(i+1); i++ }
                    else if ($i ~ /^-c./) { if (path != "unknown") path=substr($i, 3) }
                }
                if (path != "default" && path !~ /^\//) path="unknown"
                if (running > 1 && path != result) path="unknown"
                result=path
            }
            END { printf "%s\n%s", (running ? result : "stopped"), other }
        ' <<< "$named_args")
        named_state="${process_scope%%$'\n'*}"
        if [[ "$process_scope" == *$'\n'* ]]; then other_dns="${process_scope#*$'\n'}"; fi
        # 이름은 다른 DNS 제품 또는 미확인 named 변형의 조사 근거일 뿐 포트 활성 증명이 아니다.
        if [[ "$named_state" == stopped ]] && (( EUID != 0 )); then named_state=unseen; fi
    else
        named_state=unknown
    fi
    if [[ -n "$other_dns" && ( "$named_state" == stopped || "$named_state" == unseen ) ]]; then
        command_result="- 별도 DNS 설정 확인이 필요한 실행 파일: ${other_dns}"$'\n'"- 확인 범위: BIND 설정만으로 서비스 전체를 판정할 수 없습니다."
        return 0
    fi
    if [[ "$named_state" == unknown && -z "$config" ]]; then
        command_result="- named 설정 경로: 확인 불가 (CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요)"
        return 0
    fi
    if [[ -z "$config" && "$named_state" == /* ]]; then config="$named_state"; fi
    if [[ -z "$config" ]]; then
        for candidate in /etc/named.conf /etc/bind/named.conf; do
            if unix_path_blocked "$candidate"; then
                unreadable_candidate="$candidate"
                continue
            fi
            [[ -e "$candidate" || -L "$candidate" ]] || continue
            matches=$((matches + 1))
            config="$candidate"
        done
        if (( matches != 1 )); then
            command_result="- 기본 BIND 설정 후보: ${matches}개"$'\n'"- 설정 경로: CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요."
            [[ -z "$unreadable_candidate" ]] || command_result+=$'\n'"- 접근 불가: $unreadable_candidate"
            return 0
        fi
    elif [[ "$config" != /* ]]; then
        command_result="- BIND 설정 경로: 확인 불가 (절대 경로 필요)"
        return 0
    fi
    if [[ ! -f "$config" || ! -r "$config" ]]; then
        command_result="- BIND 설정 파일: 조회 불가 ($config)"
        return 0
    fi

    # 호출자가 저장 전에 사용할 수 있도록 이미 결정된 설정 경로만 보존한다.
    if [[ -n "${ref_bind_path+x}" ]]; then ref_bind_path="$config"; fi
    if ! checker=$(command -v named-checkconf); then
        for candidate in /usr/sbin/named-checkconf /usr/local/sbin/named-checkconf /opt/freeware/sbin/named-checkconf; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$checker" ]]; then
        command_result="- named-checkconf: 실행 파일을 찾을 수 없음"
        return 0
    fi

    # Read canonical policy with plugin loading suppressed and shared keys masked.
    local query=("$checker" -c -p -x "$config")
    if ! counts=$(set -o pipefail
        command_exec LC_ALL=C "${query[@]}" 2>/dev/null | LC_ALL=C awk -v mode="$mode" -v details=1 -f "${BASH_SOURCE[0]%/*}/bind_zone_policy.awk" 2>/dev/null
    ) || [[ ! "${counts%%$'\n'*}" =~ $format ]]; then
        command_result="- BIND 적용 정책: 확인 불가 (설정 파싱 또는 정책 조회 실패)"
        return 0
    fi

    local zones="" zone
    if [[ "$counts" == *$'\n'* ]]; then
        while IFS= read -r zone; do
            ciip_display_name zone "$zone"
            zones+=$'\n'"$zone"
        done <<< "${counts#*$'\n'}"
        counts="${counts%%$'\n'*}"
    fi

    if [[ "$mode" == update ]]; then
        read -r broad blocked keys primary_review forwarded forwarding_blocked forwarding_review review <<< "$counts"
        command_result="- 주 영역: 전체 허용 ${broad}개, 전면 차단 ${blocked}개, 키 정책 ${keys}개, ACL 추가 확인 ${primary_review}개"
        command_result+=$'\n'"- 보조 영역: 전달 허용 ${forwarded}개, 전달 차단 ${forwarding_blocked}개, 전달 ACL 추가 확인 ${forwarding_review}개, 기타 추가 확인 ${review}건${zones}"
        command_result+=$'\n'"- 읽은 설정: ${config}"
        # 실행 중인 named의 설정을 확인했을 때만 전체 허용과 전체 차단을 판정한다.
        if [[ "$named_state" == stopped || "$named_state" == unseen || "$named_state" == unknown ]]; then
            return 0
        elif (( broad > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="실행 중인 DNS의 주 영역에서 모든 대상의 동적 업데이트를 허용합니다."
        elif [[ -z "$other_dns" && -z "$unreadable_candidate" ]] &&
             (( blocked > 0 && keys + primary_review + forwarded + forwarding_review + review == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 DNS의 모든 주 영역에서 동적 업데이트가 차단되어 있습니다."
        fi
        return 0
    fi

    read -r broad blocked review <<< "$counts"
    command_result="- 영역 전송: 전체 허용 영역 ${broad}개, 전면 차단 영역 ${blocked}개, 추가 확인 ${review}건${zones}"
    command_result+=$'\n'"- 읽은 설정: ${config}"
    if [[ -n "$other_dns" ]]; then
        command_result+=$'\n'"- 별도 DNS 설정 확인이 필요한 실행 파일: ${other_dns}"
    fi
    if [[ "$named_state" == unknown || ( "$named_state" == unseen && -z "${CIIP_BIND_CONFIG:-}" ) ]]; then
        inspection_summary="named 실행 범위를 확인하지 못했습니다. 수집한 BIND 설정은 참고이며 다른 DNS 서비스와 실제 적용 범위를 확인하세요."
    elif [[ "$named_state" == stopped && -z "${CIIP_BIND_CONFIG:-}" ]]; then
        inspection_summary="프로세스 목록에 named가 없습니다. 남은 설정은 참고이며 DNS 서비스의 중지 여부를 확인하세요."
    elif (( broad > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 설정에서 모든 클라이언트에 전송을 허용하는 영역이 있습니다."
    elif [[ -n "$other_dns" ]]; then
        inspection_summary="확인한 BIND 정책 외에 다른 DNS 제품 또는 named 변형의 실제 설정을 확인하세요."
    elif [[ -n "$unreadable_candidate" ]]; then
        inspection_summary="접근 거부로 확인하지 못한 BIND 설정 후보가 있습니다: ${unreadable_candidate}"
    elif (( blocked > 0 && review == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단입니다."
    else
        inspection_summary="영역별 전송 조건과 승인된 보조 서버를 대조하세요."
    fi
}

audit_unix_ftp_banner() {
    local platform="$1" etc="$2" catalog="${3-}" file result kind path
    local rows inline files usable standard disabled custom uncertain terse host version
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스의 최초 접속 응답에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    command_executed=""
    command_result=""

    command_none "기본 경로에서 조회할 FTP 배너 설정 파일이나 카탈로그를 확인하지 못함"
    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*ftpd_banner[[:space:]]*=[[:space:]]*[^[:space:]]/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                print "inline " NR "행 ftpd_banner=" $0
            }
            /^[[:space:]]*banner_file[[:space:]]*=[[:space:]]*[^[:space:]]/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                print "file " $0
            }
        ' "$file" 2>/dev/null); then
            inline=0 files=0 usable=0 rows=""
            while IFS=' ' read -r kind path; do
                case "$kind" in
                    inline)
                        inline=$((inline + 1))
                        ciip_display_name path "$path"
                        rows+="  - $path"$'\n'
                        ;;
                    file)
                        files=$((files + 1))
                        if [[ "$path" == /* && -f "$path" && -r "$path" && -s "$path" ]]; then
                            usable=$((usable + 1))
                            kind="읽을 수 있음"
                        else
                            kind="읽을 수 없거나 빈 파일"
                        fi
                        ciip_display_name path "$path"
                        rows+="  - banner_file=$path ($kind)"$'\n'
                        ;;
                esac
            done <<< "$result"
            command_result+="- vsftpd ($file): 직접 배너 ${inline}건, 배너 파일 지정 ${files}건, 읽을 수 있는 파일 ${usable}건"$'\n'"$rows"
        else
            command_result+="- vsftpd ($file): 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            tolower($1) == "serverident" {
                mode=tolower($2)
                if (mode == "off") disabled++
                else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
                else if (mode == "on") custom++
                else unknown++
                sub(/^[[:space:]]+/, "")
                rows=rows "\n" NR "행 " $0
            }
            END { print standard+0, disabled+0, custom+0, (unknown+0) rows }
        ' "$file" 2>/dev/null); then
            read -r standard disabled custom uncertain <<< "${result%%$'\n'*}"
            rows=""
            if [[ "$result" == *$'\n'* ]]; then
                while IFS= read -r path; do
                    ciip_display_name path "$path"
                    rows+="  - $path"$'\n'
                done <<< "${result#*$'\n'}"
            fi
            command_result+="- ProFTPD ServerIdent ($file): 기본 On ${standard}건, Off ${disabled}건, 사용자 지정 On ${custom}건, 추가 확인 ${uncertain}건"$'\n'"$rows"
        else
            command_result+="- ProFTPD ($file): 설정 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            file="$etc/ftpaccess.ctl"
            if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
                tolower($0) ~ /^[[:space:]]*herald[[:space:]]*:/ { count++ }
                END { print count+0 }
            ' "$file" 2>/dev/null); then
                command_result+="- AIX herald 선언 ($file): ${result}건"$'\n'
            fi
            if [[ -f "$catalog" ]] && result=$(command_exec LC_ALL=C dspcat -g "$catalog" 2>/dev/null | awk '
                index($0, "FTP server (%s) ready.") { count++ }
                END { print count+0 }
            '); then
                command_result+="- AIX FTP 카탈로그 기본 템플릿 ($catalog): ${result}건"$'\n'
            else
                command_result+="- AIX FTP 카탈로그 (${catalog}): 조회 불가"$'\n'
            fi
            ;;
        HP-UX|Solaris)
            for file in "$etc/ftpd/ftpaccess" "$etc/ftpaccess"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
                    tolower($1) == "greeting" && tolower($2) == "terse" { terse++ }
                    tolower($1) == "suppresshostname" && tolower($2) == "yes" { host++ }
                    tolower($1) == "suppressversion" && tolower($2) == "yes" { version++ }
                    tolower($1) == "banner" && $2 !~ /^(#|$)/ { banner++ }
                    END { print terse+0, host+0, version+0, banner+0 }
                ' "$file" 2>/dev/null); then
                    read -r terse host version files <<< "$result"
                    command_result+="- FTP ($file): greeting terse ${terse}건, 호스트명 숨김 ${host}건, 버전 숨김 ${version}건, 배너 파일 지정 ${files}건"$'\n'
                else
                    command_result+="- ftpaccess ($file): 설정 조회 불가"$'\n'
                fi
            done
            if [[ "$platform" == Solaris && -f "$etc/default/ftpd" ]] &&
               result=$(command_exec LC_ALL=C awk '
                   /^[[:space:]]*BANNER[[:space:]]*=/ { count++ }
                   END { print count+0 }
               ' "$etc/default/ftpd" 2>/dev/null); then
                command_result+="- Solaris BANNER 선언 ($etc/default/ftpd): ${result}건"$'\n'
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- FTP 배너 설정: 기본 경로에서 확인하지 못함}"
}

read_unix_vsftpd_userlist() {
    command_exec LC_ALL=C awk -v default_file="$2" '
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

# 셋째 인자가 lines면 집계 앞에 행 번호와 지시자 이름만 한 줄씩 출력한다.
query_snmp_access_counts() {
    command_exec LC_ALL=C awk -v scope="${2:-versions}" -v lines="${3-}" '
        /^[[:space:]]*#/ { next }
        {
            directive=tolower($1)
            if (lines == "lines") {
                if (directive ~ /^((ro|rw)(community6?|user)|com2sec6?|group|view|(auth)?access|agentaddress|include(file|dir|search)?)$/)
                    print NR, directive
                else if (directive ~ /^(read|write)-community$/) print NR, directive, "형식 확인 필요"
            }
            if (scope == "acl") {
                if (directive == "view") views++
                if (directive == "access" || directive == "authaccess") access++
                if (directive == "agentaddress") {
                    for (i=2; i<=NF && $i !~ /^#/; i++) {
                        count=split(tolower($i), endpoints, ",")
                        for (j=1; j<=count; j++) {
                            if (endpoints[j] == "") continue
                            endpoint=endpoints[j]
                            sub(/^(udp|tcp)6?:/, "", endpoint)
                            if (endpoint ~ /^(127[.][0-9.]+|localhost|\[::1\])(:[0-9]+)?$/) loopback++
                            else if (endpoint ~ /^([0-9]+|[*](:[0-9]+)?|0[.]0[.]0[.]0(:[0-9]+)?|\[::\](:[0-9]+)?|:[0-9]+)$/) wildcard++
                            else other++
                        }
                    }
                }
            }
            if (directive ~ /^include(file|dir|search)?$/) { includes++; next }
            if (directive ~ /^(ro|rw)user$/ || (directive == "group" && tolower($3) == "usm")) v3++
            if (directive ~ /^(ro|rw)community6?$/) {
                legacy++
                source_field=3
                source=($3 ~ /^#/ ? "" : $3)
            } else if (directive ~ /^com2sec6?$/) {
                legacy++
                source_field=($2 == "-Cn" ? 5 : 3)
                source=$source_field
                if (scope == "acl" && (NF <= source_field || $(source_field+1) ~ /^#/)) { unknown++; next }
            } else next
            if (scope == "acl") {
                ambiguous=(NF < 2 || $2 ~ /^#/ || source ~ /^-/)
                for (k=2; k<=source_field; k++) if ($k ~ /["\\]/) ambiguous=1
                if (ambiguous) { unknown++; next }
            }
            if (source == "" || tolower(source) == "default" || source ~ /^(0[.]0[.]0[.]0\/(0|0[.]0[.]0[.]0)|::\/0)$/) broad++
            else explicit++
        }
        END {
            printf "%d:%d:%d:%d", legacy, v3, broad, includes
            if (scope == "acl")
                printf ":%d:%d:%d:%d:%d:%d:%d", explicit, unknown, views, access, loopback, wildcard, other
        }
    ' "${1:-/etc/snmp/snmpd.conf}" 2>/dev/null
}

# 점검 대상 서비스의 상태: running(실행·온디맨드 등록), stopped, unknown.
read_unix_service_state() {
    local platform="$1" kind="$2" etc="$3"
    local daemons names fmri tcp="" udp="" result processes="" file protocol
    local running=0 unknown=0 smf=false inetd=0 init=0 active xinetd details="" missing="" loopback="" reference=""
    case "$kind" in
        nfs)
            daemons='nfsd|rpc[.]nfsd|mountd|rpc[.]mountd|ganesha[.]nfsd|unfsd'
            names='nfsd|mountd|rpc[.]mountd'
            fmri='network/nfs/server'
            tcp='2049' udp='2049'
            ;;
        ftp)
            daemons='(in[.])?(ftpd|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
            names='ftp'
            fmri='network/(ftp|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
            tcp='21|990'
            ;;
        snmp)
            daemons='snmpd|snmptrapd|snmpdx|snmpdm|snmpdv1|snmpdv3(e|ne)?|snmpd64'
            # AIX의 aixmibd는 SNMP 요청을 직접 받지 않으므로 참고로만 적는다.
            reference='aixmibd'
            names='snmp|snmpd'
            fmri='(application/management|network)/(sma|net-snmp|snmp|snmpd|snmpdx|snmptrapd)'
            tcp='161' udp='161'
            ;;
        smtp)
            # master는 Postfix, smtpd는 Postfix·OpenSMTPD 프로세스다.
            daemons='sendmail|sendmail-mta|master|exim([0-9.-]*)|smtpd|qmail-send|qmail-smtpd'
            names='smtp|smtps|submission'
            fmri='network/(smtp|sendmail|postfix|exim|opensmtpd|qmail)'
            tcp='25|465|587'
            ;;
        dns)
            daemons='(in[.])?named([-_0-9].*)?|pdns_server.*|pdns_recursor|nsd|knotd|unbound|dnsmasq|coredns'
            names='domain'
            fmri='network/dns/server'
            tcp='53' udp='53'
            loopback=skip
            ;;
        samba)
            # cifsServer는 AIX Fast Connect 프로세스다.
            daemons='smbd|nmbd|samba|cifsServer'
            names='netbios-ssn|netbios-ns|microsoft-ds'
            fmri='network/(samba|smb/server)'
            tcp='139|445'
            ;;
    esac
    service_query=""

    if processes=$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) &&
       result=$(awk -v daemons="$daemons" -v reference="$reference" '
           {
               sub(/^[[:space:]]+/, "")
               sub(/[[:space:]].*$/, "")
               sub(/:$/, "")
               sub(/^.*\//, "")
           }
           NF { seen++ }
           # BIND 설정 확인 도구는 서버가 아니다.
           /^named-(checkconf|checkzone|compilezone|rrchecker|journalprint)$/ { next }
           $0 == "init" { init=1 }
           $0 ~ ("^(" daemons ")$") { active++; if (!shown[$0]++) list=list "\n  - 실행 중인 프로세스: " $0 }
           reference != "" && $0 == reference && !noted++ { list=list "\n  - 참고: " $0 " 실행 중(실행 근거로 세지 않음)" }
           $0 == "xinetd" { xinetd++ }
           $0 == "inetd" { inetd++ }
           END { if (!seen) exit 1; printf "%d %d %d %d%s", active, xinetd, inetd, init, list }
       ' <<< "$processes"); then
        read -r active xinetd inetd init <<< "${result%%$'\n'*}"
        [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
        running=$((running + active))
        # 일반 계정에 init이 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
        if (( EUID != 0 && init == 0 )); then
            unknown=$((unknown + 1))
            missing+=", 다른 계정의 프로세스"
        fi
        # xinetd가 실행 중이면 그 설정 범위를 여기서 확정하지 않는다.
        if (( xinetd > 0 )); then
            unknown=$((unknown + 1))
            missing+=", 실행 중인 xinetd의 설정"
        fi
    else
        unknown=$((unknown + 1))
        missing+=", 프로세스 목록"
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C lssrc -a 2>/dev/null | awk -v daemons="$daemons" '
                $1 == "Subsystem" && $NF == "Status" { seen=1 }
                $1 ~ ("^(" daemons ")$") {
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                    if ($NF != "inoperative") list=list "\n  - SRC: " $1 " (" $NF ")"
                }
                END { if (!seen) exit 1; printf "%d %d%s", active, unknown, list }
            '); then
                read -r active xinetd <<< "${result%%$'\n'*}"
                running=$((running + active))
                unknown=$((unknown + xinetd))
                (( xinetd == 0 )) || missing+=", SRC 상태"
                [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
            else
                unknown=$((unknown + 1))
                missing+=", SRC 목록"
            fi
            ;;
        Solaris)
            if command -v svcs >/dev/null 2>&1; then
                if result=$(command_exec LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk -v fmri="$fmri" '
                    $2 ~ /^svc:\// { seen++ }
                    $2 ~ ("^svc:/(" fmri ")(/(tcp|udp)6?)?(:|$)") {
                        if ($1 == "online" || $1 == "degraded") active++
                        else if ($1 != "disabled") unknown++
                        if ($1 != "disabled") list=list "\n  - SMF: " $2 " (" $1 ")"
                    }
                    END { if (!seen) exit 1; printf "%d %d%s", active, unknown, list }
                '); then
                    smf=true
                    read -r active xinetd <<< "${result%%$'\n'*}"
                    running=$((running + active))
                    unknown=$((unknown + xinetd))
                    (( xinetd == 0 )) || missing+=", SMF 상태"
                    [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
                else
                    unknown=$((unknown + 1))
                    missing+=", SMF 목록"
                fi
            else
                case "$(command_exec uname -s 2>/dev/null):$(command_exec uname -r 2>/dev/null)" in
                    SunOS:5.[0-9]) ;;
                    *) unknown=$((unknown + 1)); missing+=", SMF 목록" ;;
                esac
            fi
            ;;
        HP-UX) ;;
        *) unknown=$((unknown + 1)); missing+=", 플랫폼" ;;
    esac

    # inetd가 실행 중일 때만 그 설정 행이 서비스를 제공한다. SMF 환경의 inetd는 inetd.conf를 쓰지 않는다.
    file="$etc/inetd.conf"
    if (( inetd == 0 )) || [[ "$smf" == true ]]; then
        :
    elif [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk -v names="$names" -v daemons="$daemons" '
        { sub(/#.*/, "") }
        NF == 0 { next }
        {
            found=($1 ~ ("^(" names ")(/(tcp|udp)6?)?$"))
            for (i=2; i<=NF; i++) {
                program=$i
                sub(/^.*\//, "", program)
                if (program ~ ("^(" daemons ")$")) found=1
            }
            if (found) { count++; list=list "\n  - inetd.conf:" NR "행: " $1 }
        }
        END { printf "%d%s", count, list }
    ' "$file" 2>/dev/null); then
        running=$((running + ${result%%$'\n'*}))
        [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
    else
        unknown=$((unknown + 1))
        missing+=", inetd.conf"
    fi

    # 이름을 모르는 프로그램이 기본 포트에서 수신하면 중지로 보지 않는다.
    for protocol in TCP UDP; do
        file="$tcp"; [[ "$protocol" == TCP ]] || file="$udp"
        [[ -n "$file" ]] || continue
        if result=$(count_unix_service_ports "$protocol" "$file" "$loopback"); then
            (( result > 0 )) || continue
            details+=$'\n'"  - 수신 포트: $protocol ${file//|/·} ${result}건"
            (( running > 0 )) || { unknown=$((unknown + 1)); missing+=", $protocol ${file//|/·} 포트를 연 프로그램"; }
        else
            unknown=$((unknown + 1))
            missing+=", $protocol 수신 포트"
        fi
    done

    service_state=unknown
    if (( running > 0 )); then
        service_state=running
    elif (( unknown == 0 )); then
        service_state=stopped
    fi
    case "$service_state" in
        running) service_evidence="실행 중 또는 온디맨드 등록" ;;
        stopped) service_evidence="중지" ;;
        unknown) service_evidence="확인 불가" ;;
    esac
    service_evidence="- 서비스 상태: ${kind} ${service_evidence} (실행·온디맨드 근거 ${running}건, 조회 불가 ${unknown}건)${details}"
    [[ -z "$missing" ]] || service_evidence+=$'\n'"  - 확인하지 못한 것: ${missing#, }"
}

# 중지가 확인되면 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
apply_unix_service_state() {
    local label="$1"
    command_result+=$'\n'"${service_evidence}"
    if [[ "$service_state" == stopped ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="${label} 서비스가 실행 중이 아니고 동작하는 온디맨드 기동 설정도 없어 해당 없음입니다(중지된 inetd·xinetd에 남은 설정은 참고)."
    elif [[ "$service_state" != running ]]; then
        command_result+=$'\n'"- 설정 점검 결과(참고): ${status} - ${inspection_summary}"
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="${label} 서비스의 실행 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요."
    fi
}

# U-40: 모든 서버가 접근할 수 있는 것이 확실한 NFS 공유의 행 번호를 출력한다.
# 여러 줄로 나뉜 행, Kerberos·DH 인증만 허용하는 공유와 뜻이 분명하지 않은 행은 출력하지 않는다.
# 형식: aix·hpux(/etc/exports), dfstab(share 명령), sharetab(현재 공유 목록)
unix_open_nfs_shares() {
    command_exec LC_ALL=C awk -v kind="$1" -v platform="$2" '
        # AUTH_SYS나 AUTH_NONE으로 접근할 수 있는 sec= 목록인지 본다.
        function plain(list) { return (":" list ":") ~ /:(sys|unix|none|default):/ }
        function share_open(options,    n, i, item, allowed, bare, listed, other) {
            n=split(options, item, ",")
            allowed=1
            for (i=1; i<=n; i++) {
                if (item[i] ~ /^sec=/) { allowed=plain(substr(item[i], 5)); continue }
                if (item[i] ~ /^(none|access)=/ || item[i] ~ /^(none|secure)$/) return 0
                if (item[i] ~ /^(ro|rw)=/) {
                    if (platform == "Solaris" && item[i] ~ /=[*]$/) { if (allowed) bare=1 } else listed=1
                } else if (item[i] == "ro" || item[i] == "rw") { if (allowed) bare=1; else other=1 }
            }
            return bare || (!listed && !other && allowed)
        }
        function exports_open(    n, i, item, sec, sys) {
            if ($1 !~ /^\// || NF > 2 || $0 ~ /["\047]/) return 0
            if (NF == 1) return 1
            if ($2 !~ /^-./) return 0
            n=split(substr($2, 2), item, ",")
            for (i=1; i<=n; i++) {
                if (item[i] ~ /^(access|refer)=/ || item[i] == "secure") return 0
                # AIX는 access=가 없으면 ro=·rw= 목록에 없는 서버도 접근할 수 있다.
                if (kind == "hpux" && item[i] ~ /^(ro|rw)=/) return 0
                if (item[i] ~ /^sec=/) { sec=1; if (plain(substr(item[i], 5))) sys=1 }
            }
            return !sec || sys
        }
        # share 명령 한 줄을 셸처럼 낱말로 나눈다. 변수나 연결된 명령이 있으면 0을 돌려준다.
        function words(text,    i, c, quote, token, started) {
            count=0
            for (i=1; i<=length(text); i++) {
                c=substr(text, i, 1)
                if (c == "\\" || (c ~ /[$`]/ && quote != "\047")) return 0
                if (quote != "") { if (c == quote) quote=""; else token=token c; continue }
                if (c == "\"" || c == "\047") { quote=c; started=1; continue }
                if (c ~ /[;&|<>()]/) return 0
                if (c == "#" && !started) break
                if (c ~ /[[:space:]]/) { if (started) word[++count]=token; token=""; started=0; continue }
                token=token c; started=1
            }
            if (started) word[++count]=token
            return quote == ""
        }
        function command_open(    i, option, fs, options, paths, first) {
            if (!words($0) || word[1] !~ /^(\/usr\/sbin\/)?share$/) return 0
            for (i=2; i<=count; i++) {
                if (word[i] == "-p") continue
                if (word[i] ~ /^-[Fod]/) {
                    option=substr(word[i], 2, 1)
                    first=length(word[i]) > 2 ? substr(word[i], 3) : word[++i]
                    if (option == "F") fs=first
                    if (option == "o") options=options (options == "" ? "" : ",") first
                } else if (word[i] ~ /^\// && !paths) paths++
                else if (word[i] !~ /^-/ && paths == 1) paths++
                else return 0
            }
            return paths && (fs == "" || fs == "nfs") && share_open(options)
        }
        { more=($0 ~ /\\[[:space:]]*$/); joined=carry; carry=more }
        more || joined { next }
        kind == "sharetab" {
            count=split($0, field, "\t")
            if (field[1] ~ /^\// && field[3] == "nfs" && share_open(field[4])) print NR
            next
        }
        kind == "dfstab" { if (command_open()) print NR; next }
        { sub(/(^|[[:space:]])#.*/, ""); if (NF && exports_open()) print NR }
    ' "$3" 2>/dev/null
}

# U-50·U-51: DNS가 중지되면 영역 전송과 동적 업데이트가 동작하지 않으므로 양호다.
apply_unix_dns_state() {
    command_result+=$'\n'"${service_evidence}"
    # 점검자가 설정 경로를 지정했거나 일반 계정이면 중지로 판정하지 않는다.
    if [[ "$service_state" == stopped && -z "${CIIP_BIND_CONFIG:-}" ]] && (( EUID == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="DNS 서비스가 실행 중이 아니어서 $1 동작하지 않습니다(남은 설정은 참고)."
    fi
}

# 실행 중인 메일 제품을 mail_products에, 기본 설정 사용 여부를 mail_config에 적는다.
# 확인하지 못한 제품은 Other, 기본 설정을 확인하지 못하면 mail_config는 unknown이다.
read_unix_mail_product() {
    local etc="$1" rows pid name args process_args="" postfix="" sendmail=" " other="" exim="" file line process
    mail_products="" mail_config=unknown
    rows=$(command_exec LC_ALL=C UNIX95=1 ps -e -o pid= -o comm= 2>/dev/null | awk '
        NF < 2 || $1 !~ /^[0-9]+$/ { next }
        {
            name=$2; sub(/:$/, "", name); sub(/^.*\//, "", name)
            if (name ~ /^(master|sendmail|sendmail-mta|smtpd|exim[0-9.-]*|qmail-send|qmail-smtpd)$/) print $1, name
        }
    ') || return 0
    # 다른 프로세스의 인수는 기록하지 않는다.
    line=""
    while read -r pid name; do
        case "$name" in master|sendmail*) line+="${line:+|}$pid" ;; esac
    done <<< "$rows"
    if [[ -n "$line" ]]; then
        line="\$1 ~ /^($line)\$/"
        process_args=$(command_pipeline "LC_ALL=C UNIX95=1 ps -e -o pid= -o args= | awk $(command_quote "$line")" unix_process_rows "$line") || process_args=""
    fi
    while read -r pid name; do
        case "$name" in
            "") ;;
            master)
                args=$(unix_process_arguments "$pid" "$process_args")
                if [[ "$args" =~ ^/[^\ ]*postfix/(sbin/)?master(\ -[ws])*\ *$ && -z "$postfix" ]]; then
                    postfix=standard
                else
                    postfix=unknown
                fi
                ;;
            sendmail*) sendmail+="$pid " ;;
            exim*) exim=1 ;;
            smtpd) other+=smtpd ;;
            *) other+=qmail ;;
        esac
    done <<< "$rows"
    # Postfix는 접속마다 smtpd를 만든다.
    [[ -z "$postfix" ]] || other="${other//smtpd/}"
    [[ -z "$postfix" ]] || mail_products+=" Postfix"
    [[ "$sendmail" == " " ]] || mail_products+=" Sendmail"
    [[ -z "$exim" ]] || mail_products+=" Exim"
    [[ -z "$other" ]] || mail_products+=" Other"
    mail_products="${mail_products# }"
    [[ -n "$mail_products" ]] || return 0
    service_evidence+=$'\n'"  - 실행 중인 메일 제품: ${mail_products// /, }"

    if [[ "$mail_products" == Postfix && "$postfix" == standard ]]; then
        line=$(command_exec LC_ALL=C postconf -h config_directory 2>/dev/null) &&
            args=$(command_exec LC_ALL=C postconf -d -h config_directory 2>/dev/null) &&
            file=$(command_exec LC_ALL=C postconf -h multi_instance_directories 2>/dev/null) || return 0
        [[ "$line" == /* && "$line" == "$args" && -z "$file" && -r "$line/main.cf" && -r "$line/master.cf" ]] && mail_config=standard
    elif [[ "$mail_products" == Sendmail ]]; then
        # 제목을 바꾼 Sendmail의 기동 인수는 PID 파일 둘째 줄에 있다.
        for file in "$etc/mail/sendmail.pid" /var/run/sendmail.pid /system/volatile/sendmail.pid; do
            [[ -f "$file" && -r "$file" ]] || continue
            { IFS= read -r pid; IFS= read -r line; } < "$file" || :
            command_read "$file"
            [[ "$pid" =~ ^[0-9]+$ && "$sendmail" == *" $pid "* ]] || continue
            # -bl(로컬 전용)과 -C는 다른 설정 파일을 쓴다.
            [[ " $line " =~ ^\ (/usr/(sbin|lib)/)?sendmail(\ (-b[dD]|-q[0-9]+[smhdw]?|-L\ [A-Za-z0-9_-]+))+\ +$ &&
               " $line " =~ \ -b[dD]\  ]] || return 0
            [[ -r "$etc/mail/sendmail.cf" && -f "$etc/mail/sendmail.cf" ]] || return 0
            [[ ! -e "$etc/sendmail.cf" || "$etc/sendmail.cf" -ef "$etc/mail/sendmail.cf" ]] || return 0
            # 다른 설정으로 접속을 받는 Sendmail이 함께 실행 중이면 이 설정만으로 판정하지 않는다.
            line=$(unix_process_arguments "$pid" "$process_args")
            for process in $sendmail; do
                [[ "$process" != "$pid" ]] || continue
                args=$(unix_process_arguments "$process" "$process_args")
                [[ -n "$args" ]] || return 0
                case "$args" in
                    sendmail:*ing\ connections*) return 0 ;;
                    sendmail:*) ;;
                    # 접속마다 만든 자식은 주 프로세스와 인수가 같다.
                    "$line") ;;
                    *\ -b[dDsl]*|*\ -C*) return 0 ;;
                esac
            done
            mail_config=standard
            return 0
        done
    fi
}

# 실행 중인 제품을 모두 알 때, 그 가운데 없는 제품이면 0을 돌려준다.
unix_process_rows() (
    set -o pipefail
    LC_ALL=C UNIX95=1 ps -e -o pid= -o args= 2>/dev/null | awk "$1"
)

# ps -o pid= -o args= 출력에서 한 프로세스의 인수를 찾는다.
unix_process_arguments() {
    awk -v pid="$1" '$1 == pid { sub(/^[[:space:]]*[0-9]+[[:space:]]+/, ""); print; exit }' <<< "$2"
}

unix_mail_product_idle() {
    [[ -n "$mail_products" && " $mail_products " != *" Other "* && " $mail_products " != *" $1 "* ]]
}

# U-48: 기본 설정을 쓰는 제품 하나만 실행 중일 때 EXPN·VRFY 제한을 판정한다.
judge_unix_smtp_commands() {
    local etc="$1" setting="" overrides
    [[ "$service_state" == running && "$mail_config" == standard ]] || return 0
    if [[ "$mail_products" == Postfix ]]; then
        # Postfix는 EXPN을 제공하지 않는다.
        overrides=$(command_postconf_overrides vrfy 2>/dev/null) && [[ -z "$overrides" ]] || return 0
        setting=$(command_exec LC_ALL=C postconf -h disable_vrfy_command 2>/dev/null) || return 0
    else
        case "$(read_sendmail_privacy_policy "$etc/mail/sendmail.cf" smtp)" in
            "noexpn=1, novrfy=1") setting=yes ;;
            noexpn=*) setting=no ;;
        esac
    fi
    case "$setting" in
        yes)
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 ${mail_products}에서 EXPN과 VRFY 명령이 제한되어 있습니다."
            ;;
        no)
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="실행 중인 ${mail_products}에서 EXPN 또는 VRFY 명령이 제한되어 있지 않습니다."
            ;;
    esac
}

# 마운트 목록에서 네트워크 파일시스템과 지정 경로 아래의 로컬 마운트를 읽는다. 조회 실패는 1.
unix_read_mounts() {
    local platform="$1" under="${2-}" listing="" rows=""
    UNIX_NETWORK_MOUNTS=()
    UNIX_NETWORK_TYPES=()
    UNIX_SUBMOUNTS=()
    if [[ "$platform" == AIX ]]; then
        listing=$(command_exec LC_ALL=C mount 2>/dev/null) || return 1
    else
        [[ -r /etc/mnttab ]] || return 1
        listing=$(command_exec cat /etc/mnttab 2>/dev/null) || return 1
    fi
    # 출력: N|S <유형> <마운트 경로>
    rows=$(awk -v platform="$platform" -v under="$under" '
        function network(type) { return type ~ /^(nfs[234]?|cifs|smbfs|smbc|smb3|ncpfs|afs|glusterfs|ceph|lustre|gpfs|9p|davfs|stnfs|cachefs|cachefs3|nfsdyn)$/ }
        {
            if (platform == "AIX") {
                if ($1 ~ /^\//) { path=$2; type=$3 }
                else if (network($3)) { path=$2; type=$3 }
                else { path=$3; type=$4 }
            } else { path=$2; type=$3 }
            if (path !~ /^\//) next
            seen++
            if (network(type)) print "N " type " " path
            else if (under != "" && index(path, under "/") == 1 && type !~ /^(fd|proc|autofs|devfs|objfs|ctfs|mntfs)$/) print "S " type " " path
        }
        END { if (!seen) exit 1 }
    ' <<< "$listing") || return 1
    local kind fstype path
    while read -r kind fstype path; do
        case "$kind" in
            N) UNIX_NETWORK_MOUNTS+=("$path"); UNIX_NETWORK_TYPES+=("$fstype") ;;
            S) UNIX_SUBMOUNTS+=("$path") ;;
        esac
    done <<< "$rows"
}

# 네트워크 마운트가 있거나 목록을 읽지 못하면 양호를 수동진단으로 낮춘다.
unix_network_mount_gate() {
    local note=""
    if ! unix_read_mounts "$1"; then
        note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    elif (( ${#UNIX_NETWORK_MOUNTS[@]} )); then
        note="네트워크 마운트는 검색하지 않았습니다: ${UNIX_NETWORK_MOUNTS[*]}"
    fi
    [[ -n "$note" ]] || return 0
    command_result+=$'\n'"- 확인 범위: $note"
    if [[ "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="$note"
    fi
}

# 시작 파일 $1이 읽어 들이는 파일 가운데 $2(정규식)가 있거나 내용을 확인할 수 없는 것을 한 줄씩 출력한다. 실행하지 않는다.
# $3(정규식)이 있는 줄보다 앞에서 읽는 파일은 뒤의 값이 우선하므로 뺀다. $4(패턴)는 따로 점검하는 파일이다.
# $5는 홈이며, 비워 두면 계정마다 따로 점검하는 시작 파일은 뺀다. 대상을 정할 수 없는 줄은 '?'로 시작하며, 양호만 막거나 현황에만 적는다.
# $7은 $4에 해당하는 파일 중 호출부가 이미 읽은 경로 목록이다.
unix_startup_includes() {
    local file="$1" word="$2" depth="${6:-1}" row name path found display
    local rules setting="" inspected=${7:-$'\n'}
    rules=$(<"${BASH_SOURCE[0]%/*}/startup_assignments.awk") || rules=""
    [[ -n "$rules" ]] || { printf '%s: 판독 규칙 확인 불가\n' "$file"; return; }
    case "$word" in *TMOUT*) setting=TMOUT ;; *PATH*) setting=PATH ;; *umask*) setting=umask ;; esac
    while IFS= read -r row; do
        [[ -n "$row" ]] || continue
        name="${row#*:}"
        ciip_display_name display "$file ${row%%:*}행"
        case "$name" in
            !export) printf '?%s: 명령 치환으로 지정하는 TMOUT 확인 필요\n' "$display"; continue ;;
            !PATH) printf '%s: PATH 대입값 확인 필요\n' "$display"; continue ;;
            !source:*)
                if [[ "$name" == !source: || "$inspected" != *$'\n'"${name#!source:}"$'\n'* ]]; then
                    printf '!%s: 읽는 파일 확인 필요\n' "$display"
                fi
                continue ;;
        esac
        [[ "$name" != "?" ]] || { printf '?%s: 읽는 파일이나 명령을 정할 수 없음\n' "$display"; continue; }
        for path in $name; do
            [[ -z "${4-}" || "$path" != ${4-} ]] || continue
            ciip_display_name display "$path"
            if unix_path_blocked "$path"; then printf '%s: 접근 불가\n' "$display"; continue; fi
            [[ -e "$path" || -L "$path" ]] || continue
            if [[ ! -f "$path" ]] || (( depth > 5 )) || ! found=$(command_exec LC_ALL=C awk -v word="$word" '
                # \\로 이어진 줄은 한 줄로 합친다. csh에서는 그 자리가 빈칸이다.
                {
                    line=held $0; held=""
                    if (!sub(/(^|[ \t])#.*/, "", line) && sub(/\\$/, (line ~ /^[ \t]*set(env)?[ \t]/ ? " " : ""), line)) { held=line; next }
                }
                line ~ word { n++ }
                END { if (held != "" && held ~ word) n++; print n+0 }
            ' "$path" 2>/dev/null); then
                printf '%s: 확인 불가\n' "$display"
            elif (( found > 0 )); then
                printf '%s: 설정 확인 필요\n' "$display"
            else
                inspected+="$path"$'\n'
                unix_startup_includes "$path" "$word" "" "${4-}" "${5-}" "$((depth + 1))"
            fi
        done
    done < <(command_exec LC_ALL=C awk -v assign="${3-}" -v home="${5-}" -v setting="$setting" -v profile=/etc/profile "$rules"'
        BEGIN {
            simple="[ \t]*((export|readonly|typeset[ \t]+-[A-Za-z]+)[ \t]+[A-Za-z0-9_=\" \t]+|[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_.:/\"-]*)[ \t]*"
            simple="^" simple "(;" simple ")*;?[ \t]*$"
        }
        function add(name) {
            name=NR ":" (name ~ /^\/[-A-Za-z0-9_.\/+,@:%*?]*$/ ? name : "?")
            if (name != list[n]) list[++n]=name
        }
        { sub(/(^|[ \t])#.*/, "") }
        assign != "" && $0 ~ assign { n=0 }
        # 읽기 전용으로 정한 TMOUT은 뒤에서 읽는 파일이 바꾸지 못한다.
        locked { next }
        {
            if (setting=="TMOUT" && dynamic_setting($0, setting)) list[++n]=NR ":!export"
            if (setting=="PATH" && dynamic_setting($0, setting)) list[++n]=NR ":!PATH"
            if (startup_profile(FILENAME,profile) && (setting=="PATH" || setting=="umask")) remember_literal($0, literal, assignments)
            # for로 도는 변수는 목록의 이름을 하나씩 본다. 한 줄에서 여러 번 정하면 모두 본다.
            rest=$0
            while (match(rest, /(^|[;&|{ \t])for[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in[ \t]/)) {
                key=substr(rest, RSTART, RLENGTH); sub(/[ \t]+in[ \t]$/, "", key); sub(/.*[ \t]/, "", key)
                rest=substr(rest, RSTART+RLENGTH)
                value=rest; sub(/;.*/, "", value); gsub(/["\047]/, "", value)
                loop[key]=(row[key] == NR ? loop[key] " " : "") value; row[key]=NR
            }
            for (key in loop) if (match($0, "(^|[;&|{ \t])" key "=[^ \t;&|]*")) {
                value=substr($0, RSTART, RLENGTH); sub(/^[^=]*=/, "", value); gsub(/["\047]/, "", value)
                loop[key]=loop[key] " " value
            }
            rest=$0
            while (match(rest, /(^|[;&|(){!`]|(^|[ \t;])(then|do|else|elif|if|while|until|command|builtin)[ \t])[ \t]*\\?([.]|source|eval)[ \t]+/)) {
                verb=substr(rest, RSTART, RLENGTH)
                rest=substr(rest, RSTART+RLENGTH)
                # 터미널 종류를 정하는 명령의 출력은 시작 설정을 바꾸지 않는다.
                if (verb ~ /eval/ && rest ~ /^"?(`|[$][(])[ \t]*(\/[-A-Za-z0-9_.\/]*\/)?(ttytype|tset|resize|dircolors|ssh-agent)[ \t`)]/) continue
                if (verb ~ /eval/) { add("?"); continue }
                name=rest
                if (sub(/^"?(~|[$]HOME|[$][{]HOME[}])\//, home "/", name) && home == "") {
                    if (name !~ /^\/[.](profile|bash_profile|bash_login|bashrc|kshrc|cshrc|tcshrc|login)([" \t;&|)]|$)/) add("?")
                    continue
                }
                if (name ~ /^\047[^\047]*\047/) { sub(/^\047/, "", name); sub(/\047.*/, "", name) }
                else { sub(/^"/, "", name); sub(/[ \t;&|)<>"].*/, "", name) }
                key=name; gsub(/[${}]/, "", key)
                if (name ~ /^[$]/ && (key in loop)) {
                    count=split(loop[key], item, /[ \t]+/)
                    for (i=1; i<=count; i++) if (item[i] != "") add(item[i])
                } else if (startup_profile(FILENAME,profile) && (setting=="PATH" || setting=="umask") && variable_source(name))
                    list[++n]=NR ":!source:" literal[key]
                else add(name)
                split("", literal)
            }
        }
        # readonly만 따로 적은 줄은, 값을 정한 줄부터 단순한 대입과 export만 이어질 때 함께 실행된다고 본다.
        assign ~ /TMOUT/ && NF {
            if ($0 !~ simple) follows=0
            else if ($0 ~ /^[ \t]*((export|readonly|typeset[ \t]+-[A-Za-z]+)[ \t]+)?TMOUT=/) follows=1
            if (follows && $0 ~ /(^|;)[ \t]*(readonly|typeset[ \t]+-[A-Za-z]*r[A-Za-z]*)[ \t]+([A-Za-z0-9_=]+[ \t]+)*TMOUT([ \t=;]|$)/) locked=1
        }
        END { for (i=1; i<=n; i++) print list[i] }
    ' "$file" 2>/dev/null)
}

# U-12: 전역 파일이 읽어 들이는 다른 파일이 TMOUT을 바꿀 수 있으면 값을 확정하지 않는다.
audit_unix_timeout_includes() {
    local file row found="" named=false
    for file in "$@"; do
        [[ -f "$file" && -r "$file" ]] || continue
        while IFS= read -r row; do
            [[ -n "$row" ]] || continue
            [[ "$row" == \?* ]] || named=true
            found+=$'\n'"  - ${row#\?}"
        done < <(unix_startup_includes "$file" "(^|[^A-Za-z0-9_])(TMOUT=|unset[ \t]+TMOUT)" "(^|[^A-Za-z0-9_])TMOUT=")
    done
    [[ -n "$found" ]] || return 0
    command_result+=$'\n'"- TMOUT을 바꿀 수 있는 다른 파일:$found"
    # csh 계열은 TMOUT을 쓰지 않는다.
    [[ "${shell_scope-}" != csh:* && -z "${csh_problem-}" && "$diagnosis_result" != MANUAL ]] || return 0
    # 대상을 정할 수 없는 줄만 있으면 양호만 막고, 이미 확인한 취약은 바꾸지 않는다(Debian·RedHat과 같다).
    [[ "$named" == true || "$diagnosis_result" == GOOD ]] || return 0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="전역 시작 파일이 읽어 들이는 다른 파일에서 TMOUT을 바꾸는지 확정할 수 없습니다. 표시된 파일과 실제 적용 값을 확인하세요."
}

# U-12: 전역 값이 기준에 맞을 때 개인 시작 파일의 재지정을 찾는다. 파일은 실행하지 않는다.
audit_unix_personal_timeouts() {
    local rules
    rules=$(<"${BASH_SOURCE[0]%/*}/startup_assignments.awk") || rules=""
    local accounts name home shell file files word rows row display seen=$'\n' found="" unread=""
    if ! accounts=$(command_exec awk -F: '
        NF == 7 && $1 !~ /^[+#-]/ && $6 ~ /^\// && $7 !~ /\/(false|nologin|sync|shutdown|halt)$/ { print $1 ":" $6 ":" $7 }
    ' "$1" 2>/dev/null) || [[ -z "$accounts" ]]; then
        unread=$'\n  - 로컬 계정 목록'
    fi
    while IFS=: read -r name home shell; do
        [[ -n "$name" ]] || continue
        case "$shell" in
            */csh|*/tcsh) files=".cshrc .tcshrc .login"; word=autologout ;;
            *) files=".profile .bash_profile .bash_login .bashrc .kshrc"; word=TMOUT ;;
        esac
        [[ "$seen" != *$'\n'"$word $home"$'\n'* ]] || continue
        seen+="$word $home"$'\n'
        for file in $files; do
            file="${home%/}/$file"
            ciip_display_name display "$name ($file"
            if unix_path_blocked "$file"; then
                unread+=$'\n'"  - $display 접근 불가)"
                break
            fi
            [[ -e "$file" || -L "$file" ]] || continue
            if [[ ! -f "$file" ]] || ! rows=$(command_exec LC_ALL=C awk -v word="$word" "$rules"'
                { sub(/^[ \t]*#.*/, ""); sub(/[ \t]#.*/, "") }
                word=="TMOUT" && dynamic_setting($0, word) { print NR "행: 명령 치환으로 지정하는 TMOUT 확인 필요"; next }
                # 값을 바꾸는 구문만 적고 같은 줄의 다른 구문은 적지 않는다.
                {
                    count=split($0, part, /[;&|]+/)
                    for (i=1; i<=count; i++) {
                        text=" " part[i] " "
                        if ((word == "TMOUT" && text ~ /[^A-Za-z0-9_$]TMOUT=/) ||
                            text ~ ("[^A-Za-z0-9_](un)?set[ \t](.*[ \t])?" word "[^A-Za-z0-9_]")) {
                            sub(/^[ \t]+/, "", text); sub(/[ \t]+$/, "", text)
                            print NR "행: " text
                        }
                    }
                }
            ' "$file" 2>/dev/null); then
                unread+=$'\n'"  - $display 읽기 실패)"
                continue
            fi
            [[ -n "$rows" ]] || continue
            while IFS= read -r row; do
                ciip_display_name row "$row"
                found+=$'\n'"  - $display $row)"
            done <<< "$rows"
        done
    done <<< "$accounts"
    [[ -z "$found" ]] || command_result+=$'\n'"- 개인 시작 파일에서 다시 지정:$found"
    [[ -z "$unread" ]] || command_result+=$'\n'"- 확인하지 못한 개인 시작 파일:$unread"
    if [[ -z "$found$unread" ]]; then
        command_result+=$'\n- 개인 시작 파일의 재지정: 없음 (로컬 계정)'
        return 0
    fi
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="전역 설정은 기준에 맞지만 개인 시작 파일에서 다시 지정했거나 확인하지 못한 계정이 있습니다. 표시된 계정의 실제 적용 값을 확인하세요."
}
