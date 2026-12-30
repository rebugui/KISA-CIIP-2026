#!/bin/bash
# Resolve policy only for an identified sshd executable and recoverable launch scope.
# Current files + launch arguments are evidence, not a snapshot of daemon memory.
# results.sh가 없으면 기록하지 않는다.
declare -F command_read >/dev/null || command_read() { :; }
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

# Process titles and systemd displays lose argument boundaries. Accept only
# an exact executable and known switches that never consume a value.
ciip_sshd_same_file() {
    [[ "$2" == /* && "$2" != *[[:space:]]* && "$2" -ef "$1" ]]
}

ciip_sshd_default_args() {
    local binary="$1" args="$2" flag
    ciip_sshd_same_file "$binary" "${args%% *}" || return 1
    args=${args#"${args%% *}"}
    while [[ -n "$args" ]]; do
        args=${args# }
        flag=${args%% *}
        case "$flag" in -D|-e|-d|-dd|-ddd|-q|-4|-6|-i) ;; *) return 1 ;; esac
        args=${args#"$flag"}
    done
}

# 배포판 유닛의 $SSHD_OPTS가 비어 있으면 성공한다. 유닛에 직접 적은 값이나 다른 환경 파일이 있으면 실패한다.
ciip_sshd_opts_empty() {
    local file=/etc/default/ssh line rows
    rows="$(command_exec systemctl show -p Environment -p EnvironmentFiles "$1" 2>/dev/null)" || return 1
    while IFS= read -r line; do
        case "$line" in
            Environment=*SSHD_OPTS=*) return 1 ;;
            EnvironmentFiles=|"EnvironmentFiles=$file "*) ;;
            EnvironmentFiles=*) return 1 ;;
        esac
    done <<< "$rows"
    [[ -e "$file" || -L "$file" ]] || return 0
    command_exec awk '
        /^[[:space:]]*[#;]/ { next }
        /SSHD_OPTS/ && !/^[[:space:]]*SSHD_OPTS=(""|\047\047)?[[:space:]]*$/ { set=1 }
        END { exit set }
    ' "$file" 2>/dev/null
}

# 두 번째 인수가 true이면 값이 빈 것을 확인한 $SSHD_OPTS는 인수가 없는 것으로 본다.
ciip_sshd_socket_default() {
    local binary="$1" empty_opts="${2:-false}" socket service launch executable found=false
    for socket in ssh.socket sshd.socket; do
        command_exec systemctl is-active --quiet "$socket" 2>/dev/null || continue
        service=$(command_exec systemctl show -p Triggers "$socket" 2>/dev/null) || return 1
        case "$service" in Triggers=ssh.service|Triggers=sshd.service) ;; *) return 1 ;; esac
        launch=$(command_exec systemctl show -p ExecStart "${service#Triggers=}" 2>/dev/null) || return 1
        [[ "$launch" == "ExecStart={ path="*" ; argv[]="*" ; "* && "$launch" != *$'\n'* && "$launch" != *'} {'* ]] || return 1
        executable=${launch#*"path="}
        ciip_sshd_same_file "$binary" "${executable%% ; *}" || return 1
        launch=${launch#*"argv[]="}
        launch=${launch%% ; *}
        if [[ "$empty_opts" == true && "$launch" == *' $SSHD_OPTS' ]] && ciip_sshd_opts_empty "${service#Triggers=}"; then
            launch=${launch%' $SSHD_OPTS'}
        fi
        ciip_sshd_default_args "$binary" "$launch" || return 1
        found=true
    done
    [[ "$found" == true ]]
}

# sshd -T resolves the actual value. Inspect only the directives that can
# make that value connection-dependent, without logging the file contents.
ciip_sshd_scope_file() {
    local file="$1" depth="$2" directives line pattern path in_match=false
    local -a matches=()
    (( depth <= 16 )) && [[ -f "$file" && -r "$file" ]] || return 1
    for path in ${stack[@]+"${stack[@]}"}; do
        [[ ! "$path" -ef "$file" ]] || return 1
    done
    # Bash 4.4는 같은 이름의 지역 배열을 먼저 비우므로 다른 이름에 옮긴 뒤 만든다.
    local -a above=(${stack[@]+"${stack[@]}"})
    local -a stack=(${above[@]+"${above[@]}"} "$file")
    directives=$(command_exec LC_ALL=C awk -v no_match="${no_match:-false}" '
        {
            sub(/^[ \t]+/, "")
            if (no_match=="true" && /^"/) exit 1
            key=tolower($0); sub(/[ \t=\r].*/, "", key)
            if (key=="match") {print "M"; next}
            if (key=="permitrootlogin") {print "P"; next}
            if (key!="include") next
            sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "")
            word=""; quote=""
            for (i=1; i<=length; i++) {
                c=substr($0,i,1)
                if (c=="\\") {if (++i>length) exit 1; word=word substr($0,i,1)}
                else if (quote!="") {if(c==quote) quote=""; else word=word c}
                else if (c=="\"" || c=="\047") quote=c
                else if (c=="#" && word=="") break
                else if (c ~ /[ \t\r]/) {if(word!="") print "I" word; word=""}
                else word=word c
            }
            if (quote!="") exit 1
            if (word!="") print "I" word
        }' "$file" 2>/dev/null) || return 1
    while IFS= read -r line; do
        case "$line" in
            M) [[ "${no_match:-false}" == false ]] || return 1; in_match=true ;;
            P) [[ "$in_match" == false ]] || return 1 ;;
            I*)
                [[ "$in_match" == false ]] || return 1
                pattern=${line#I}
                [[ "$pattern" == /* ]] || pattern="/etc/ssh/$pattern"
                # Empty IFS keeps spaces within paths. Expansion is globbing only.
                IFS=''
                matches=( $pattern )
                IFS=$' \t\n'
                if [[ -z "${matches[0]:-}" ]]; then
                    [[ "$pattern" == *[\*\?\[]* ]] || return 1
                    continue
                fi
                for path in "${matches[@]}"; do
                    ciip_sshd_scope_file "$path" "$((depth+1))" || return 1
                done ;;
        esac
    done <<< "$directives"
}

# 두 번째 인수가 true이면 포함 파일까지 Match가 하나도 없어야 성공한다.
ciip_sshd_scope() (
    local IFS=$' \t\n' no_match="${2:-false}"
    local -a stack=()
    shopt -s nullglob
    shopt -u failglob
    ciip_sshd_scope_file "$1" 0
)

# U-62: 실행 중인 sshd가 모두 표준 설정 파일을 쓰고 배너를 인수로 바꾸지 않았는지 확인한다.
# 실행 중인 sshd가 없으면 다음 시작 때 쓸 표준 설정을 본다.
ciip_sshd_standard_launch() {
    local config=/etc/ssh/sshd_config binary comm name title token option i running=false socket
    local -a argv=()
    binary=$(type -P sshd) && [[ "$binary" == /* ]] || return 1
    for comm in /proc/[0-9]*/comm; do
        { read -r name <"$comm"; } 2>/dev/null || continue
        [[ "$name" == sshd ]] || continue
        [[ "${comm%comm}exe" -ef "$binary" ]] || return 1
        command_read -0 "${comm%comm}cmdline"
        argv=()
        while IFS= read -r -d '' token; do
            [[ -z "$token" ]] || argv+=("$token")
        done 2>/dev/null <"${comm%comm}cmdline" || return 1
        (( ${#argv[@]} )) || return 1
        if (( ${#argv[@]} == 1 )) && [[ "${argv[0]}" == 'sshd: '* ]]; then
            title=${argv[0]#sshd: }
            [[ "$title" == *' [listener]'* ]] || continue
            ciip_sshd_default_args "$binary" "${title%%" [listener]"*}" || return 1
            running=true
            continue
        fi
        running=true
        for ((i=1; i<${#argv[@]}; i++)); do
            token=${argv[i]} option=""
            case "$token" in
                -D|-e|-d|-dd|-ddd|-q|-4|-6|-i|-p?*|-h?*|-c?*|-g?*|-u?*|-E?*) continue ;;
                -p|-h|-c|-g|-u|-E) i=$((i+1)); continue ;;
                -f|-o) i=$((i+1)); option=${argv[i]:-} ;;
                -f?*|-o?*) option=${token#-?} ;;
                *) return 1 ;;
            esac
            if [[ "$token" == -f* ]]; then
                [[ "$option" == /* && "$option" -ef "$config" ]] || return 1
            elif [[ "$(printf %s "$option" | tr '[:upper:]' '[:lower:]')" =~ ^[[:space:]\"]*(banner|include|match)([[:space:]=\"]|$) ]]; then
                return 1
            fi
        done
    done
    [[ "$running" == false ]] || return 0
    for socket in ssh.socket sshd.socket; do
        command_exec systemctl is-active --quiet "$socket" 2>/dev/null || continue
        ciip_sshd_socket_default "$binary" true || return 1
        break
    done
}

ciip_linux_sshd_policy() {
    local default_config="$1" binary proc arg title config output value scoped unknown=false
    local found=false allowed=false token option i config_seen option_tokens instance
    local -a argv=() options=()
    shift
    ciip_ssh_verdict=MANUAL
    ciip_ssh_evidence=$'- SSH 확인 범위: 실행 인수와 현재 설정 파일 (실행 후 설정 변경 여부 별도 확인)\n'
    binary=$(type -P sshd) || binary=''
    if [[ "$binary" != /* || "$binary" == *[[:space:]]* || ! -x "$binary" ]]; then
        ciip_ssh_evidence+=$'- 실행 중인 sshd: 확인 불가 (바이너리·설정 범위)\n'
        return 0
    fi
    if (( $# == 0 )); then
        if [[ "${ssh_socket_only:-false}" == true ]] && ciip_sshd_socket_default "$binary"; then
            set -- socket
        else
            ciip_ssh_evidence+=$'- 실행 중인 sshd: 확인 불가 (바이너리·설정 범위)\n'
            return 0
        fi
    fi
    for proc in "$@"; do
        argv=(); options=(); config="$default_config"; config_seen=false; option_tokens=0
        instance="sshd PID ${proc##*/}"
        if [[ "$proc" == socket ]]; then
            instance="sshd 소켓 유닛"
            argv=("$binary")
        elif [[ ! "$proc/exe" -ef "$binary" ]]; then
            unknown=true
            ciip_ssh_evidence+="- sshd PID ${proc##*/}: 실행 파일 또는 인수 조회 불가"$'\n'
            continue
        else
            command_read -0 "$proc/cmdline"
            if [[ ! -r "$proc/cmdline" ]]; then
                unknown=true
                ciip_ssh_evidence+="- $instance: 실행 파일 또는 인수 조회 불가"$'\n'
                continue
            fi
            arg=''
            if ! { while IFS= read -r -d '' arg; do
                [[ -z "$arg" ]] || argv+=("$arg")
            done < "$proc/cmdline"; } 2>/dev/null || [[ -n "$arg" ]]; then
                unknown=true
                ciip_ssh_evidence+="- $instance: 인수 읽기 실패 또는 마지막 NUL 경계 누락"$'\n'
                continue
            fi
        fi
        if [[ -n "${argv[0]:-}" ]] && (( ${#argv[@]} == 1 )) && [[ "${argv[0]}" == 'sshd: '* ]]; then
            title=${argv[0]#sshd: }
            # OpenSSH session titles do not identify another listening instance.
            if [[ "$title" =~ ^[^[:space:]]+@[^[:space:]]+$ || "$title" =~ ^[^[:space:]]+[[:space:]]\[(priv|net|preauth)\]$ ]]; then
                continue
            fi
            if [[ "$title" =~ [[:space:]]\[listener\]([[:space:]][0-9]+[[:space:]]of[[:space:]][0-9]+-[0-9]+[[:space:]]startups)?$ ]] &&
               ciip_sshd_default_args "$binary" "${title%%" [listener]"*}"; then
                argv=("$binary")
            else
                unknown=true
                ciip_ssh_evidence+="- sshd PID ${proc##*/}: 재작성된 프로세스 제목이라 원래 실행 인수 경계 확인 불가"$'\n'
                continue
            fi
        fi
        if [[ "${argv[0]:-}" != sshd ]] && ! ciip_sshd_same_file "$binary" "${argv[0]:-}"; then
            unknown=true; continue
        fi
        scoped=false
        for ((i=1; i<${#argv[@]}; i++)); do
            token=${argv[i]}
            case "$token" in
                -D|-e|-d|-dd|-ddd|-q|-4|-6|-i) ;;
                -f|-o|-p|-h|-c|-g|-u|-E)
                    i=$((i+1))
                    if (( i >= ${#argv[@]} )); then scoped=true; break; fi
                    option=${argv[i]}
                    case "$token" in
                        -f) if [[ "$config_seen" == true && "$config" != "$option" ]]; then scoped=true; fi; config=$option; config_seen=true ;;
                        -o) options+=(-o "$option"); option_tokens=$((option_tokens+2)) ;;
                    esac
                    ;;
                -f?*) option=${token#-f}; if [[ "$config_seen" == true && "$config" != "$option" ]]; then scoped=true; fi; config=$option; config_seen=true ;;
                -o?*) options+=(-o "${token#-o}"); option_tokens=$((option_tokens+2)) ;;
                *) scoped=true ;;
            esac
        done
        for option in ${options[@]+"${options[@]}"}; do
            if [[ "$(printf %s "$option" | tr '[:upper:]' '[:lower:]')" =~ ^[[:space:]]*(include|match)([[:space:]=]|$) ]]; then scoped=true; fi
        done
        if [[ "$scoped" == true || "$config" != /* || ! -f "$config" || ! -r "$config" ]]; then
            unknown=true
            ciip_ssh_evidence+="- $instance: 설정 경로·인수 범위 확인 필요"$'\n'
            continue
        fi
        if ! ciip_sshd_scope "$config"; then
            unknown=true
            ciip_ssh_evidence+="- $instance: Include·Match 또는 설정 읽기 범위 확인 필요"$'\n'
            continue
        fi
        if ! output=$(command_exec "$binary" -T -f "$config" ${options[@]+"${options[@]}"} </dev/null 2>/dev/null); then
            unknown=true
            ciip_ssh_evidence+="- $instance: 실효 설정 조회 실패"$'\n'
            continue
        fi
        value=$(awk '$1=="permitrootlogin" {n++;value=$2} END {if(n==1)print value}' <<< "$output")
        case "$value" in
            no) found=true ;;
            yes|prohibit-password|without-password|forced-commands-only) found=true; allowed=true ;;
            *) unknown=true ;;
        esac
        ciip_ssh_evidence+="- $instance 설정 파일: ${config}"$'\n'
        ciip_ssh_evidence+="- $instance 실효 설정: PermitRootLogin ${value:-확인 불가}, 실행 -o 옵션 ${option_tokens}개 토큰"$'\n'
    done
    if [[ "$allowed" == true ]]; then
        ciip_ssh_verdict=VULNERABLE
    elif [[ "$found" == true && "$unknown" == false ]]; then
        ciip_ssh_verdict=GOOD
    else
        ciip_ssh_evidence+=$'- 추가 확인: 식별되지 않은 인스턴스·실행 인수의 정책\n'
    fi
}
