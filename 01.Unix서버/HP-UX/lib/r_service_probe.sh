#!/bin/bash
# 담당자가 r 서비스를 미사용(INACTIVE)으로 지정했을 때, 이와 어긋나는 흔적을 조회한다.
# 출력: active(사용 중 확인), trace(사용 여부 불확실), 없으면 빈 값. 조회 실패는 흔적으로 보지 않는다.
# 인자: inetd.conf, xinetd.conf, xinetd.d
# results.sh가 없으면 기록하지 않는다.
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

ciip_r_service_probe() {
    local inetd_conf="$1" xinetd_conf="$2" xinetd_dir="$3" awk_bin=awk
    local names="rlogin|rsh|rexec|login|shell|exec"
    local processes result line unit file disabled=" " active=0 trace=0 smf=0
    [[ -x /usr/xpg4/bin/awk ]] && ! declare -F ciip_solaris_tool >/dev/null && awk_bin=/usr/xpg4/bin/awk
    # 프로세스 이름만 한 줄씩 남긴다.
    processes="$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null |
        "$awk_bin" '{ sub(/^[ \t]+/, ""); sub(/[ \t]+$/, ""); sub(/^.*\//, ""); print }')" || processes=""
    r_probe_running() {
        printf '%s\n' "$processes" | "$awk_bin" -v re="^($1)\$" '$0 ~ re { found=1 } END { exit !found }'
    }
    r_probe_running '(in[.])?(rlogind|rshd|rexecd)' && active=1

    if command -v inetadm >/dev/null 2>&1 && result="$(command_exec LC_ALL=C inetadm 2>/dev/null)"; then
        smf=1
        printf '%s\n' "$result" | "$awk_bin" -v re="^svc:/network/(rsh|rlogin|rexec|shell|exec)(:|\$)" '
            $1 == "enabled" && ($3 ~ re || $3 == "svc:/network/login:rlogin") { found=1 }
            END { exit !found }' && active=1
    fi
    if command -v lssrc >/dev/null 2>&1; then
        for unit in login shell exec; do
            command_exec LC_ALL=C lssrc -t "$unit" 2>/dev/null |
                "$awk_bin" -v name="$unit" '$1 == name && $NF == "active" { found=1 } END { exit !found }' && active=1
        done
    fi
    if command -v systemctl >/dev/null 2>&1; then
        for unit in rlogin rsh rexec; do
            command_exec systemctl is-active --quiet "$unit.service" "$unit.socket" 2>/dev/null && active=1
        done
        # login·shell·exec는 흔한 이름이라 .service만으로는 r 서비스인지 알 수 없다.
        for unit in login shell exec; do
            command_exec systemctl is-active --quiet "$unit.socket" 2>/dev/null && active=1
            command_exec systemctl is-active --quiet "$unit.service" 2>/dev/null && trace=1
        done
    fi

    # 설정 항목은 상위 데몬이 실행 중일 때만 사용 중으로 본다. SMF 시스템의 inetd.conf는 적용되지 않는다.

    command_read_files "$inetd_conf" "$xinetd_conf"
    if (( ! smf )) && [[ -f "$inetd_conf" && -r "$inetd_conf" ]] &&
        command_exec "$awk_bin" -v re="^($names)(/(tcp|udp)6?)?\$" '
            /^[ \t]*#/ { next }
            { service=$1; sub(/^.+:/, "", service); program=$6; sub(/^.*\//, "", program)
              if (program == "tcpd") { program=$7; sub(/^.*\//, "", program) }
              if (service ~ re || program ~ /^(in[.])?(rlogind|rshd|rexecd)$/) found=1 }
            END { exit !found }' "$inetd_conf" 2>/dev/null; then
        if r_probe_running '(openbsd-|inetutils-)?inetd'; then active=1; else trace=1; fi
    fi
    if [[ -f "$xinetd_conf" && -r "$xinetd_conf" ]]; then
        disabled=" $(command_exec "$awk_bin" '
            { sub(/#.*/, "") }
            $1 == "defaults" { defaults=1 }
            defaults && $1 == "disabled" && ($2 == "=" || $2 == "+=") { for (i=3; i<=NF; i++) printf "%s ", $i }
            /}/ { defaults=0 }' "$xinetd_conf" 2>/dev/null) "
    fi
    for file in "$xinetd_dir"/*; do
        [[ -f "$file" && -r "$file" ]] || continue
        case "${file##*/}" in *.*|*~) continue ;; esac
        command_read_files "$file"
        # 출력: 서비스 이름과 disable 값(없으면 ?)
        result="$(command_exec "$awk_bin" -v re="^($names)\$" '
            function close_block() { if (current ~ re) print current, (state == "" ? "?" : state); current=""; state="" }
            { sub(/#.*/, "") }
            $1 == "service" { close_block(); current=tolower($2); sub(/[{]$/, "", current); next }
            $1 ~ /^}/ { close_block(); next }
            tolower($0) ~ /^[ \t]*disable[ \t]*=/ { state=tolower($0); sub(/^[^=]*=/, "", state); gsub(/[ \t]/, "", state) }
            END { close_block() }' "$file" 2>/dev/null)" || continue
        while read -r unit line; do
            [[ -n "$unit" && "$line" != yes && "$disabled" != *" $unit "* ]] || continue
            if [[ "$line" == no ]] && r_probe_running xinetd; then active=1; else trace=1; fi
        done <<< "$result"
    done

    # TCP 512~514 수신. 다른 프로세스로 식별된 포트(예: rsyslog의 514)는 제외한다.
    if command -v ss >/dev/null 2>&1 && result="$(command_exec LC_ALL=C ss -H -tlnp 2>/dev/null)"; then
        printf '%s\n' "$result" | "$awk_bin" '
            $4 ~ /:(512|513|514)$/ && (!/users:/ || /"(x?inetd|systemd|(in\.)?(rlogind|rshd|rexecd))"/) { found=1 }
            END { exit !found }' && trace=1
    else
        command_exec LC_ALL=C netstat -an 2>/dev/null | "$awk_bin" '
            $NF == "LISTEN" && ($1 ~ /[.:](512|513|514)$/ || $4 ~ /[.:](512|513|514)$/) { found=1 }
            END { exit !found }' && trace=1
    fi

    if (( active )); then echo active; elif (( trace )); then echo trace; fi
}
