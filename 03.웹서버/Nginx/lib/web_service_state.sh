#!/bin/bash

# Only the final filter output belongs in the command log. Never spool an
# unfiltered process list or configuration dump to the evidence file.
ciip_web_failure() {
    if declare -F command_log_failed >/dev/null; then command_log_failed; fi
    return 125
}

ciip_web_temp() {
    local reserved
    if [[ -n "${CIIP_COMMAND_DIR:-}" ]]; then
        reserved="$CIIP_COMMAND_DIR/web.${BASHPID:-$$}.$RANDOM$RANDOM"
        (umask 077; set -C; : > "$reserved") 2>/dev/null || { ciip_web_failure; return 125; }
    else
        reserved=$(umask 077; mktemp) && [[ -f "$reserved" && ! -L "$reserved" ]] || { ciip_web_failure; return 125; }
    fi
    if [[ -n "${1:-}" ]]; then printf -v "$1" '%s' "$reserved"
    else printf '%s\n' "$reserved"; fi
}

ciip_web_chdir() (
    if [[ "$2" == physical ]]; then cd -P -- "$1" && pwd
    else cd -- "$1" && pwd -P; fi
)

ciip_web_directory() {
    local path="$1" shown=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        path=$(command_quote "$1")
        if [[ "$2" == physical ]]; then shown="cd -P -- $path && pwd"
        else shown="cd -- $path && pwd -P"; fi
    fi
    ciip_web_output "$shown" ciip_web_chdir "$1" "$2"
}

ciip_web_output() (
    local shown="$1" tmp rc=0 read_rc=0
    shift
    set -o pipefail
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then "$@"; return; fi
    tmp=$(ciip_web_temp) || return 125
    trap "$(printf 'command -p rm -f -- %q' "$tmp")" EXIT
    local -a codes
    "$@" | cat > "$tmp" && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    (( codes[1] == 0 )) || { ciip_web_failure; return 125; }
    rc=${codes[0]}
    command_raw "$shown" "$tmp" "$rc"
    cat -- "$tmp" || read_rc=$?
    (( read_rc == 0 || read_rc == 141 )) || { ciip_web_failure; return 125; }
    return "$rc"
)

# web_source is the caller's argv array. The filter receives the original
# stdout and pipefail keeps a failed producer distinct from zero matches.
ciip_web_run_filter() {
    LC_ALL=C "${web_source[@]}" | LC_ALL=C "$@"
}

ciip_web_filter() {
    local arg shown=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        shown=LC_ALL=C
        for arg in "${web_source[@]}"; do shown+=" $(command_quote "$arg")"; done
        shown+="${web_redirect_in:-} | LC_ALL=C"
        for arg in "$@"; do shown+=" $(command_quote "$arg")"; done
    fi
    ciip_web_output "$shown" ciip_web_run_filter "$@"
}

# Service state only needs a matching token. Keep the executable and the
# instance options for the two readers which compare configuration paths.
ciip_web_process_filter() {
    local product="$1" mode="$2" pattern="$3"
    if [[ "$mode" != instance || "$product" == Tomcat ]]; then
        ciip_web_filter awk -v mode="$mode" -v pattern="$pattern" 'length {seen=1} match($0,pattern) {print substr($0,RSTART,RLENGTH)} END {if (mode=="state" && !seen) exit 1}'
        return
    fi
    ciip_web_filter awk -v product="$product" -v pattern="$pattern" '
        product=="Apache" {
            if ($1 !~ /(^|\/)(httpd|apache2)([.](prefork|worker|event))?:?$/) {
                if (match($0,pattern)) print substr($0,RSTART,RLENGTH)
                next
            }
            printf "%s",$1
            for(i=2;i<=NF;i++) if ($i ~ /^-[df]/ || $(i-1)=="-f") printf " %s",$i
            print ""
        }
        product=="Nginx" {
            if ($1!="nginx:" || $2!="master" || $3!="process") {
                if (match($0,pattern)) print substr($0,RSTART,RLENGTH)
                next
            }
            printf "%s %s %s",$1,$2,$3
            if (NF>=4) printf " %s",$4
            for(i=5;i<=NF;i++) if ($i ~ /^-[pc]/ || $(i-1)=="-c") printf " %s",$i
            print ""
        }
    '
}

ciip_web_ps() {
    local -a web_source=(ps -e -ww -o args=)
    ciip_web_process_filter "$@"
}

ciip_web_cmdline() {
    local -a web_source=(tr '\0' ' ')
    local web_redirect_in=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then web_redirect_in=" < $(command_quote "$1")"; fi
    ciip_web_process_filter "$2" "$3" "$4" < "$1" 2>/dev/null
}

ciip_web_proc_scan() {
    local entry line
    for entry in /proc/[0-9]*/cmdline; do
        [[ -r "$entry" ]] || continue
        line="$(LC_ALL=C tr '\0' ' ' < "$entry" 2>/dev/null)" || continue
        printf '%s\n' "$line"
    done | LC_ALL=C awk -v pattern="$1" "$2"
}

ciip_web_proc_state() {
    # Even a successfully read empty cmdline produces one line. Failed reads
    # produce none, including when a process disappears during collection.
    local filter='match($0,pattern) {print substr($0,RSTART,RLENGTH)} END {if (!NR) exit 3}'
    local shown="" pattern_arg filter_arg
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        command_quote "$1" pattern_arg
        command_quote "$filter" filter_arg
        shown="for entry in /proc/[0-9]*/cmdline; do [[ -r \"\$entry\" ]] || continue; line=\"\$(LC_ALL=C tr '\0' ' ' < \"\$entry\" 2>/dev/null)\" || continue; printf '%s\n' \"\$line\"; done | LC_ALL=C awk -v pattern=$pattern_arg $filter_arg"
    fi
    ciip_web_output "$shown" ciip_web_proc_scan "$1" "$filter"
}

# Report-only note when the inspected web server or WAS has no running process.
# Reads the process list; it never changes a verdict.
ciip_web_state() {
    local name pattern processes="" found=0
    local webtob='^(([^[:blank:]]*/)?(wsm|htl|hth[0-9]*|webtob)([[:blank:]]|$)|WebtoB[[:blank:]]+Engine-[0-9]+)'
    local lib="${SCRIPT_DIR:-.}/lib"
    if [[ -f "$lib/jeus.sh" ]]; then
        # The WAS alone decides: a running WebtoB must not hide a stopped JEUS.
        name="JEUS" pattern='jeus[.][A-Za-z0-9_.]*Bootstrapper|DomainAdminServerBootstrappe[r]'
    elif [[ -f "$lib/webtob.sh" ]]; then name="WebtoB" pattern="$webtob"
    elif [[ -f "$lib/apache.sh" ]]; then
        name="Apache" pattern='^([^[:blank:]]*/)?(httpd|apache2)([.](prefork|worker|event))?([[:blank:]:]|$)'
    elif [[ -f "$lib/nginx.sh" ]]; then name="Nginx" pattern='^(nginx:|([^[:blank:]]*/)?nginx([[:blank:]]|$))'
    elif [[ -f "$lib/tomcat.sh" ]]; then name="Tomcat" pattern='org[.]apache[.]catalina[.]startup[.]Bootstrap'
    else return 0; fi
    if processes="$(ciip_web_ps "$name" state "$pattern" 2>/dev/null)"; then
        found=1
    elif processes="$(ciip_web_proc_state "$pattern" 2>/dev/null)"; then
        found=1
    fi
    if (( ! found )); then
        printf '%s' "프로세스 조회에 실패해 ${name} 실행 여부를 확인하지 못했습니다."
    elif ! command -p grep -Eq "$pattern" <<< "$processes"; then
        printf '%s' "점검을 실행한 서버에서 ${name} 프로세스가 확인되지 않았습니다(중지 상태로 보임). 판정은 설정·증적 기준입니다."
    fi
    return 0
}
