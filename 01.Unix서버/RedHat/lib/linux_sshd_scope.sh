#!/bin/bash
# Resolve policy only for an identified sshd executable and recoverable launch scope.
# Current files + launch arguments are evidence, not a snapshot of daemon memory.
# results.sh가 없으면 기록하지 않는다.
declare -F command_ran >/dev/null || command_ran() { :; }

ciip_linux_sshd_policy() {
    local default_config="$1" binary proc arg title config output value scoped unknown=false
    local found=false allowed=false token option i config_seen option_tokens
    local -a argv=() options=()
    shift
    ciip_ssh_verdict=MANUAL
    ciip_ssh_evidence='[SSH] 실행 인수와 현재 설정 파일 기준; 실행 후 설정 변경 여부 별도 확인. '
    binary=$(type -P sshd) || binary=''
    if [[ "$binary" != /* || ! -x "$binary" || "$#" == 0 ]]; then
        ciip_ssh_evidence+='실행 중 sshd의 바이너리·설정 범위 확인 불가. '
        return 0
    fi
    for proc in "$@"; do
        argv=(); options=(); config="$default_config"; config_seen=false; option_tokens=0
        command_ran "$proc/exe, $proc/cmdline 읽기"
        if [[ ! "$proc/exe" -ef "$binary" || ! -r "$proc/cmdline" ]]; then
            unknown=true
            ciip_ssh_evidence+="PID ${proc##*/}: 실행 파일 또는 인수 조회 불가. "
            continue
        fi
        arg=''
        if ! { while IFS= read -r -d '' arg; do
            [[ -z "$arg" ]] || argv+=("$arg")
        done < "$proc/cmdline"; } 2>/dev/null || [[ -n "$arg" ]]; then
            unknown=true
            ciip_ssh_evidence+="PID ${proc##*/}: 인수 읽기 실패 또는 마지막 NUL 경계 누락. "
            continue
        fi
        if [[ -n "${argv[0]:-}" ]] && (( ${#argv[@]} == 1 )) && [[ "${argv[0]}" == 'sshd: '* ]]; then
            title=${argv[0]#sshd: }
            # OpenSSH session titles do not identify another listening instance.
            if [[ "$title" =~ ^[^[:space:]]+@[^[:space:]]+$ || "$title" =~ ^[^[:space:]]+[[:space:]]\[(priv|net|preauth)\]$ ]]; then
                continue
            fi
            # setproctitle destroys argv boundaries. A path may contain tokens such
            # as " -D" which cannot be distinguished from another option here.
            unknown=true
            ciip_ssh_evidence+="PID ${proc##*/}: 재작성된 프로세스 제목은 원래 실행 인수 경계 확인 불가. "
            continue
        fi
        if [[ -z "${argv[0]:-}" ]] || [[ "${argv[0]}" != "$binary" && "${argv[0]}" != sshd ]]; then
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
            ciip_ssh_evidence+="PID ${proc##*/}: 설정 경로·인수 범위 확인 필요. "
            continue
        fi
        if ! scoped=$(command_ran "awk (Include·Match 확인) $config"; awk 'tolower($0) ~ /^[[:space:]]*(include|match)([[:space:]=]|$)/ {scope=1} END {print scope+0}' "$config" 2>/dev/null) || [[ "$scoped" != 0 ]]; then
            unknown=true
            ciip_ssh_evidence+="PID ${proc##*/}: Include·Match 또는 설정 읽기 범위 확인 필요. "
            continue
        fi
        if ! output=$(command_ran "$binary -T -f $config ${options[*]-}"; ciip_bounded_check 10 "$binary" -T -f "$config" ${options[@]+"${options[@]}"} 2>/dev/null); then
            unknown=true
            ciip_ssh_evidence+="PID ${proc##*/}: 실효 설정 조회 실패. "
            continue
        fi
        value=$(awk '$1=="permitrootlogin" {n++;value=$2} END {if(n==1)print value}' <<< "$output")
        case "$value" in
            no) found=true ;;
            yes|prohibit-password|without-password|forced-commands-only) found=true; allowed=true ;;
            *) unknown=true ;;
        esac
        ciip_ssh_evidence+="PID ${proc##*/}: ${config}, PermitRootLogin=${value:-미확인}, 실행 -o 옵션 ${option_tokens}개 토큰. "
    done
    if [[ "$allowed" == true ]]; then
        ciip_ssh_verdict=VULNERABLE
    elif [[ "$found" == true && "$unknown" == false ]]; then
        ciip_ssh_verdict=GOOD
    else
        ciip_ssh_evidence+='식별되지 않은 인스턴스·실행 인수의 정책 추가 확인. '
    fi
}
