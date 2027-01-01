#!/bin/bash
# AIX 부팅 때 실행되는 파일에서 서비스를 시작하는 줄을 찾는다.
# 결과는 호출한 쪽에서 선언한 startup_count, startup_unknown, startup_details에 더한다.

# aix_start_rows KIND FILE NAMES [GROUP]
# KIND가 inittab이면 기동 동작이 있는 행의 명령만, script면 셸 스크립트 전체를 본다.
# NAMES는 데몬 이름(경로 제외) 정규식, GROUP은 startsrc -g로 시작하는 그룹이다.
# 첫 줄에 건수, 다음 줄부터 "행 번호<TAB>원문"을 출력한다. 미확정 행은 번호 앞에 ?가 붙는다.
aix_start_rows() {
    command_exec LC_ALL=C awk -v kind="$1" -v names="$3" -v group="${4-}" \
        -f "$SCRIPT_DIR/lib/aix_startup.awk" "$2" 2>/dev/null
}

aix_startup_unknown() {
    local name
    ciip_display_name name "$1"
    startup_unknown=$((startup_unknown + 1))
    startup_details+=$'\n'"- 자동 시작 $name: 확인 불가"
}

# aix_startup_file KIND FILE NAMES [GROUP]
aix_startup_file() {
    local rows row name
    [[ -e "$2" || -L "$2" ]] || return 0
    if [[ ! -f "$2" ]] || ! rows=$(aix_start_rows "$@") || [[ ! "${rows%%$'\n'*}" =~ ^[0-9]+$ ]]; then
        aix_startup_unknown "$2"
        return 0
    fi
    [[ "$rows" == *$'\n'* ]] || return 0
    ciip_display_name name "$2"
    while IFS= read -r row; do
        if [[ "$row" == '?'* ]]; then
            startup_unknown=$((startup_unknown + 1))
            row="${row#?}"
            startup_details+=$'\n'"- 자동 시작 대상 확인 필요 $name (행 ${row%%$'\t'*}): ${row#*$'\t'}"
            continue
        fi
        startup_count=$((startup_count + 1))
        startup_details+=$'\n'"- 자동 시작 $name (행 ${row%%$'\t'*}): ${row#*$'\t'}"
    done <<< "${rows#*$'\n'}"
}

# aix_startup_scripts RC_D SCRIPT_NAMES NAMES [GROUP]
# 이름이 SCRIPT_NAMES에 맞는 시작 스크립트와, 이름은 달라도 데몬을 시작하는 스크립트를 센다.
aix_startup_scripts() {
    local folder script service name mode
    [[ -e "$1" || -L "$1" ]] || return 0
    if [[ ! -d "$1" || ! -r "$1" || ! -x "$1" ]]; then
        aix_startup_unknown "$1"
        return 0
    fi
    for folder in "$1"/rc*.d; do
        [[ -d "$folder" ]] || continue
        if [[ ! -r "$folder" || ! -x "$folder" ]]; then
            aix_startup_unknown "$folder"
            continue
        fi
        for script in "$folder"/S*; do
            [[ -f "$script" ]] || continue
            if [[ ! -x "$script" ]]; then
                # 점검 계정은 실행할 수 없어도 부팅 때 root는 실행할 수 있다.
                mode=$(command_exec ls -ldL "$script" 2>/dev/null) || mode=""
                [[ "${mode%%[[:space:]]*}" == *[xs]* ]] || continue
            fi
            service="${script##*/S}"
            while [[ "$service" == [0-9]* ]]; do service="${service#?}"; done
            if [[ "$service" =~ ^($2)$ ]]; then
                ciip_display_name name "$script"
                startup_count=$((startup_count + 1))
                startup_details+=$'\n'"- 자동 시작 $name"
            else
                aix_startup_file script "$script" "$3" "${4-}"
            fi
        done
    done
}

# aix_startup_nis INITTAB RC_NFS RC_D
# NIS+(rpc.nisd)는 가이드가 허용하므로 세지 않는다.
aix_startup_nis() {
    local names='(rpc[.])?yp(bind|serv|xfrd|passwdd|updated)' rows
    aix_startup_file inittab "$1" "$names" yp
    # rc.nfs는 inittab에 실행하는 행이 있을 때만 부팅 때 실행된다.
    if [[ -f "$1" ]] && rows=$(aix_start_rows inittab "$1" 'rc[.]nfs') && [[ "$rows" != 0 ]]; then
        aix_startup_file script "$2" "$names" yp
    fi
    aix_startup_scripts "$3" "nis|NIS|yp|rc[.](nis|yp)|$names.*" "$names" yp
}

# aix_startup_snmp INITTAB RC_TCPIP RC_D NAMES
aix_startup_snmp() {
    aix_startup_file inittab "$1" "$4"
    aix_startup_file script "$2" "$4"
    aix_startup_scripts "$3" 'snmp|snmp(d|trapd).*' "$4"
}
