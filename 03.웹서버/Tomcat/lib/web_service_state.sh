#!/bin/bash
# Report-only note when the inspected web server or WAS has no running process.
# Reads the process list; it never changes a verdict.
ciip_web_state() {
    local name pattern processes="" entry line found=0
    local webtob='^(([^[:blank:]]*/)?(wsm|htl|hth[0-9]*|webtob)([[:blank:]]|$)|WebtoB[[:blank:]]+Engine-[0-9]+)'
    local lib="${SCRIPT_DIR:-.}/lib"
    if [[ -f "$lib/jeus.sh" ]]; then
        # The WAS alone decides: a running WebtoB must not hide a stopped JEUS.
        name="JEUS" pattern='jeus\.[A-Za-z0-9_.]*Bootstrapper|DomainAdminServerBootstrapper'
    elif [[ -f "$lib/webtob.sh" ]]; then name="WebtoB" pattern="$webtob"
    elif [[ -f "$lib/apache.sh" ]]; then
        name="Apache" pattern='^([^[:blank:]]*/)?(httpd|apache2)(\.(prefork|worker|event))?([[:blank:]:]|$)'
    elif [[ -f "$lib/nginx.sh" ]]; then name="Nginx" pattern='^(nginx:|([^[:blank:]]*/)?nginx([[:blank:]]|$))'
    elif [[ -f "$lib/tomcat.sh" ]]; then name="Tomcat" pattern='org\.apache\.catalina\.startup\.Bootstrap'
    else return 0; fi
    if processes="$(LC_ALL=C ps -e -ww -o args= 2>/dev/null)" && [[ -n "$processes" ]]; then
        found=1
    else
        processes=""
        for entry in /proc/[0-9]*/cmdline; do
            [[ -r "$entry" ]] || continue
            line="$(tr '\0' ' ' < "$entry" 2>/dev/null)" || continue
            found=1
            processes+="$line"$'\n'
        done
    fi
    if (( ! found )); then
        printf '%s' "프로세스 조회에 실패해 ${name} 실행 여부를 확인하지 못했습니다."
    elif ! grep -Eq "$pattern" <<< "$processes"; then
        printf '%s' "점검을 실행한 서버에서 ${name} 프로세스가 확인되지 않았습니다(중지 상태로 보임). 판정은 설정·증적 기준입니다."
    fi
    return 0
}
