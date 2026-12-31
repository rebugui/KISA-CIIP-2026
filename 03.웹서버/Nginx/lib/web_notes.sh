#!/bin/bash
# Reference collectors run only after the caller has finished its decision.
web_notes() {
    local wn_data
    if ciip_reference_begin; then
        if wn_data=$("$@" 2>/dev/null); then
            [[ -z "$wn_data" ]] || evidence+=$'\n'"$wn_data"
        else
            evidence+=$'\n- 참고 추가 자료: 확인 불가'
        fi
        ciip_reference_end
    else
        evidence+=$'\n- 참고 추가 자료: 확인 불가 (임시 저장 실패)'
    fi
    return 0
}

wn_show() {
    local label="$1" rows="$2"
    if [[ -z "$rows" ]]; then printf -- '- 참고 %s: 없음\n' "$label"; return; fi
    awk -v label="$label" 'NR<=20 {line[NR]=$0}
        END {printf "- 참고 %s: %d행%s\n", label,NR,(NR>20?" (앞 20행만 표시, 나머지 생략)":"")
             for(i=1;i<=NR && i<=20;i++) printf "- 참고 %s [%d]: %s\n",label,i,line[i]}' <<< "$rows"
}

wn_query() {
    local label="$1" rows
    shift
    if rows=$("$@" 2>/dev/null); then wn_show "$label" "$rows"
    else printf -- '- 참고 %s: 확인 불가\n' "$label"; fi
}

wn_stat() {
    local path="$1" parent
    shift
    if [[ "$path" != /* || "$path" == / ]]; then printf -- '- 참고 경로: 확인 불가\n'
    elif [[ -e "$path" || -L "$path" ]]; then wn_query "$path" command_exec ls "$@" "$path"
    else
        parent=${path%/*}
        while [[ -n "$parent" && ! -e "$parent" ]]; do parent=${parent%/*}; done
        if [[ -x "${parent:-/}" ]]; then printf -- '- 참고 %s: 없음\n' "$path"
        else printf -- '- 참고 %s: 확인 불가\n' "$path"; fi
    fi
}

wn_host() {
    wn_query '운영체제와 커널' command_exec uname -a
    if [[ "$1" == JEUS ]] && command -v ifconfig >/dev/null; then
        wn_query '네트워크 인터페이스' command_exec ifconfig -a
    elif command -v ip >/dev/null; then
        wn_query 'IP 주소' command_exec ip address show
    elif command -v ifconfig >/dev/null; then
        wn_query 'IP 주소' command_exec ifconfig -a
    else
        wn_query 'IP 주소' command_exec hostname -I
    fi
}

wn_processes() {
    local product="$1" rows name rest users=" " key
    local -a web_source=(ps -ef)
    if rows=$(ciip_web_filter awk -v p="$product" '
        $2 ~ /^[0-9]+$/ && NF>=8 {
            exe=tolower($8); sub(/^.*\//,"",exe); sub(/:$/,"",exe)
            if (p=="Apache" && exe!~/^(httpd|apache2)([.](prefork|worker|event))?$/) next
            if (p=="Nginx" && exe!="nginx") next
            if (p=="WebtoB" && exe!~/^(wsm|hth|htl|wsproc)$/) next
            if (p=="Tomcat" && !(exe~/^(java|jsvc|tomcat[0-9]*)$/ && tolower($0)~/catalina|tomcat/)) next
            if (p=="JEUS" && !(exe~/^(java|jeus.*)$/ && tolower($0)~/jeus/)) next
            print
        }'); then
        wn_show "$product ps -ef" "$rows"
        case "$product" in
            Apache)
                wn_show '계정별 프로세스 수' "$(awk 'NF {c[$1]++} END{for (u in c) print u,c[u]}' <<< "$rows")"
                web_source=(ps -e -o pid= -o group= -o comm=)
                wn_query 'Apache PID·그룹' ciip_web_filter awk '$3~/^(httpd|apache2)([.](prefork|worker|event))?$/'
                ;;
            Nginx) wn_show '마스터 계정' "$(awk '/master process/ {print $1}' <<< "$rows")" ;;
            WebtoB)
                while read -r name rest; do
                    [[ "$name" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ && "$users" != *" $name "* ]] || continue
                    users+="$name "
                    wn_query "$name 그룹" command_exec id "$name"
                done <<< "$rows" ;;
        esac
    else printf -- '- 참고 %s ps -ef: 확인 불가\n' "$product"; fi
    if [[ "$product" == Apache || "$product" == Tomcat ]]; then
        web_source=(env)
        wn_query "$product 환경" ciip_web_filter awk -v p="$product" '
            index(toupper($0),toupper(p)) && /^[a-zA-Z_][a-zA-Z_0-9]*=/'
    fi
    wn_host "$product"
}

wn_paths() {
    local wn_path
    for wn_path in "$@"; do wn_stat "$wn_path" -ld; done
}

wn_jeus_config() {
    local conf="${1%/*}"
    if [[ "$conf" != /* ]]; then conf="${jeus_domain_dir:-}/config"; fi
    if [[ "$conf" == /config ]]; then printf -- '- 참고 도메인 설정: 확인 불가\n'; return; fi
    wn_paths "$conf/nodes.xml" "$conf/security/SYSTEM_DOMAIN/policies.xml" "$conf/servlet/web.xml" "$conf/servlet/webcommon.xml"
}

wn_wtb_config() {
    local path conf="" seen=""
    printf -- '- 참고 WEBTOBDIR: %s\n' "${WEBTOBDIR:-미지정}"
    for path in "$@" "${CIIP_WEBTOB_CONFIG:-}" "${WEBTOBDIR:+$WEBTOBDIR/config/http.m}"; do
        [[ "$path" == /*/http.m ]] || continue
        conf=${path%/*}
        [[ "$seen" != *$'\n'"$conf"$'\n'* ]] || continue
        seen+=$'\n'"$conf"$'\n'
        wn_paths "$path" "$conf/wsconfig"
        wn_stat "$conf" -al
    done
    [[ -n "$seen" ]] || printf -- '- 참고 설정 폴더: 확인 불가\n'
}

wn_upload() {
    local product="$1" target="$2" path
    local -a web_source
    wn_stat "$target" -ld
    if [[ "$product" == Apache ]]; then
        for path in /var/www/html/uploads /var/www/uploads /opt/uploads; do
            [[ "$path" == "$target" ]] || wn_stat "$path" -ld
        done
        if [[ "$target" == /* && "$target" != / && -d "$target" && ! -L "$target" ]]; then
            wn_query '업로드 파일' command_exec ls -A "$target"
        else printf -- '- 참고 업로드 파일: 확인 불가\n'; fi
    elif [[ "$product" == Tomcat && "$target" != /var/www/html/uploads ]]; then
        wn_stat /var/www/html/uploads -ld
    fi
}

wn_version() {
    local p="$1" exe="$2"
    case "$p" in
        Apache) if [[ -n "$exe" ]]; then wn_query 'Apache 빌드' command_exec "$exe" -V
            else printf -- '- 참고 Apache 빌드: 확인 불가\n'; fi ;;
        Tomcat)
            if [[ -n "${version_output:-}" ]]; then
                wn_show 'Tomcat 빌드·OS·JVM' "$version_output"
            elif [[ -n "${info:-}" ]]; then wn_show 'Tomcat 빌드·OS·JVM' "$info"
            else printf -- '- 참고 Tomcat 빌드·OS·JVM: 확인 불가\n'; fi ;;
        *)
            if [[ -n "${output:-}" ]]; then
                local banners
                banners=$(awk -v p="$p" 'index(tolower($0),tolower(p)) && /[0-9]/' <<< "$output") || banners=""
                wn_show "$p 버전 출력" "${banners:-확인 불가}"
            elif [[ "$p" == WebtoB && -z "$exe" && -n "${WEBTOB_HOME:-}${WEBTOB6_HOME_PATH:-}${WEBTOBDIR:-}" ]]; then
                printf -- '- 참고 WebtoB 버전: 확인 불가 (설치 경로 확인 필요)\n'
            elif [[ "$p" == JEUS ]]; then wn_query 'JEUS 버전' command_exec jeusadmin -fullversion
            elif command -v wscfl >/dev/null; then wn_query 'WebtoB 버전' command_exec wscfl -v
            else wn_query 'WebtoB 버전' command_exec webtob -v; fi ;;
    esac
}

# Bash 변수나 awk가 NUL을 버리기 전에 바이트 경계를 문자로 기록한다.
wn_read_text() {
    local LC_ALL=C part=""
    while IFS= read -r -d '' part; do
        printf '%s\\0' "$part" || return 1
    done
    printf '%s' "$part"
}

wn_text() {
    local product="$1" mode="$2" file="$3" label="$4"
    local -a web_source
    if [[ -z "$file" ]]; then printf -- '- 참고 %s: 확인 불가 (경로 미지정)\n' "$label"; return; fi
    [[ "$file" == /* ]] || file="$PWD/$file"
    if [[ ! -e "$file" && ! -L "$file" && -x "${file%/*}" ]]; then printf -- '- 참고 %s %s: 없음\n' "$label" "$file"
    elif [[ ! -f "$file" || ! -r "$file" || -L "$file" ]]; then printf -- '- 참고 %s %s: 확인 불가\n' "$label" "$file"
    else
        local web_redirect_in=" < $(command_quote "$file")"
        web_source=(wn_read_text)
        wn_query "$label ${5:-$file}" ciip_web_filter awk -v "product=$product" -v "item=$mode" -f "$SCRIPT_DIR/lib/web_notes.awk" < "$file"
    fi
}

wn_wtb() {
    local mode="${ITEM_ID#WEB-}" file
    if [[ $# == 0 || -z "$1" ]]; then
        set -- "${CIIP_WEBTOB_CONFIG:-${WEBTOBDIR:+$WEBTOBDIR/config/http.m}}"
    fi
    for file in "$@"; do
        if [[ "$mode" == 11 ]]; then wn_text WebtoB all "$file" 'http.m'; fi
        if [[ "$mode" == 26 && "$file" == /* && -f "$file" && -r "$file" && ! -L "$file" ]]; then
            # 이 파일은 다른 제품에도 배포된다. webtob_text.awk는 WebtoB 폴더에만 있다.
            local parsers="$SCRIPT_DIR/lib"
            local -a web_source=(env CIIP_WEBTOB_KEYS=ERRORLOG,LOGGING,FORMAT CIIP_WEBTOB_SECTION= awk -f "$parsers/webtob_text.awk" "$file")
            wn_query "로그 연결과 형식 $file" ciip_web_filter awk -F '\t' '
                (($1=="NODE" || $1=="VHOST") && ($3=="ERRORLOG" || $3=="LOGGING")) ||
                ($1=="LOGGING" && $3=="FORMAT") {print $6 ": " $1, $2, $3 "=" $4}'
            continue
        fi
        wn_text WebtoB "$mode" "$file" 'WebtoB 설정 행'
    done
}

wn_jeus_headers() {
    local file=""
    if [[ -f "${SCRIPT_DIR:-.}/lib/jeus.sh" ]] && source "${SCRIPT_DIR:-.}/lib/jeus.sh"; then
        if jeus_find_domain; then file="$jeus_domain_dir/config/domain.xml"; fi
    fi
    wn_text JEUS 16 "$file" '응답 헤더'
    wn_text JEUS all "$file" 'domain.xml'
}

wn_proxy() {
    local pid ids
    local -a web_source=(env)
    wn_query '프록시 환경' ciip_web_filter awk 'tolower($0)~/^(http|https|ftp|no)_proxy=/'
    web_source=(ps -e -ww -o pid= -o args=)
    if ! ids=$(ciip_web_filter awk '$1~/^[0-9]+$/ && $2~/(^|\/)java$/ && tolower($0)~/jeus/ {print $1}'); then
        printf -- '- 참고 JEUS JVM: 확인 불가\n'
    elif [[ -z "$ids" ]]; then printf -- '- 참고 JEUS JVM: 없음\n'
    else
        for pid in $ids; do
            web_source=(tr '\000' '\n')
            if [[ -r "/proc/$pid/cmdline" ]]; then
                local web_redirect_in=" < /proc/$pid/cmdline"
                wn_query "JVM $pid 프록시" ciip_web_filter awk '/^-D((http|https|ftp)[.](proxyHost|proxyPort|nonProxyHosts)|socksProxy(Host|Port)|java.net.useSystemProxies)=/' < "/proc/$pid/cmdline"
            else printf -- '- 참고 JVM %s 프록시: 확인 불가\n' "$pid"; fi
        done
    fi
}

wn_logs() {
    local key="$1" dir path
    local -a web_source
    shift
    for dir in "$@"; do
        if [[ "$dir" != /* || "$dir" == / || ! -d "$dir" || -L "$dir" ]]; then wn_stat "$dir" -ld; continue; fi
        web_source=(find "$dir" -exec ls -ld '{}' +)
        wn_query '로그 상세' command_exec "${web_source[@]}"
    done
    case "$key" in
        CIIP_JEUS_LOG_DIR)
            if [[ -z "${jeus_domain_dir:-}" ]]; then jeus_find_domain || :; fi
            if [[ "${jeus_domain_dir:-}" == /* ]]; then
                wn_query 'logs 외부 로그' command_exec find "$jeus_domain_dir/servers" -name logs -type d -prune -o -name '*.log' -type f -exec ls -ld '{}' +
            else printf -- '- 참고 logs 외부 로그: 확인 불가\n'; fi ;;
        CIIP_WEBTOB_LOG_DIR) wn_wtb ;;
        CIIP_APACHE_LOG_DIR)
            for path in /var/log/httpd /var/log/apache2 /usr/local/apache*/logs; do
                [[ "$path" != *'*'* ]] || continue
                wn_stat "$path" -ld
                if [[ -d "$path" && ! -L "$path" ]]; then wn_stat "$path" -al; fi
            done
            printf -- '- 참고 ServerRoot (빌드 기본): %s\n' "${ap_root:-확인 불가}"
            wn_config Apache ;;
    esac
}

# Follow literal includes as data, without re-running a server configuration test.
wn_walk() {
    local file="$1" depth="$2" child spec includes base source="$1" target hops=0
    local IFS=$'\n'
    [[ -n "$file" && "$file" == /* && "$file" != *$'\n'* ]] || return 0
    [[ "$visited" != *$'\n'"$file"$'\n'* ]] || return 0
    if (( depth>24 )); then printf -- '- 참고 Include %s: 확인 불가 (깊이 초과)\n' "$file"; return; fi
    visited+="$file"$'\n'
    if [[ ! -f "$file" || ! -r "$file" ]]; then printf -- '- 참고 설정 %s: 확인 불가\n' "$file"; return; fi
    if [[ -L "$file" && "$file" != */sites-enabled/* && "$file" != */mods-enabled/* && "$file" != */conf-enabled/* ]]; then
        printf -- '- 참고 링크 %s: 확인 불가\n' "$file"; return
    fi
    while [[ -L "$source" ]]; do
        if (( hops >= 40 )) || ! target="$(ciip_web_read_link "$source")" ||
           [[ -z "$target" || "$target" =~ [[:cntrl:]] ]]; then
            printf -- '- 참고 링크 %s: 확인 불가\n' "$file"; return
        fi
        [[ "$target" == /* ]] || target="${source%/*}/$target"
        source="$target"
        hops=$((hops+1))
    done
    if [[ ! -f "$source" || ! -r "$source" ]]; then printf -- '- 참고 설정 %s: 확인 불가\n' "$file"; return; fi
    if [[ "$mode" == 04 && "$depth" == 0 ]]; then wn_text "$product" all "$source" '주 설정' "$file"; fi
    wn_text "$product" "$mode" "$source" "$product 설정 행" "$file"
    if [[ "$product" == Apache && "$mode" == 04 && "$file" == */autoindex.* ]]; then wn_stat "$file" -ld; fi
    if [[ "$product" == Nginx ]]; then
        if ! includes=$(command_exec LC_ALL=C awk -v product=Nginx -v item=includes -f "$SCRIPT_DIR/lib/web_notes.awk" "$source" 2>/dev/null); then
            printf -- '- 참고 Include: 확인 불가\n'; return
        fi
    elif ! includes=$(command_exec awk 'tolower($1)~/^include(optional)?$/ {
            sub(/^[ \t]*[^ \t]+[ \t]+/,"");sub(/[;#].*$/,"");sub(/[ \t\r]+$/,"")
            gsub(/^["\047]|["\047]$/,"");print
        }' "$source" 2>/dev/null); then printf -- '- 참고 Include: 확인 불가\n'; return; fi
    while IFS= read -r spec; do
        [[ -n "$spec" ]] || continue
        [[ "$spec" == /* ]] || spec="$root/$spec"
        if [[ "$spec" == / || "$spec" == /dev/* || "$spec" == /proc/* || "$spec" == /sys/* || "$spec" == */../* ]]; then
            printf -- '- 참고 Include: 확인 불가 (경로)\n'; continue
        fi
        for child in $spec; do
            if [[ -d "$child" ]]; then
                for base in "$child"/*; do [[ ! -f "$base" ]] || wn_walk "$base" "$((depth+1))"; done
            elif [[ -e "$child" || "$child" != *'*'* ]]; then wn_walk "$child" "$((depth+1))"; fi
        done
    done <<< "$includes"
}

wn_config() {
    local product="$1" mode="${ITEM_ID#WEB-}" main="" root="" line path folder visited=$'\n' folders=$'\n'
    if [[ "$product" == Apache ]]; then
        main="${CIIP_APACHE_CONFIG:-}"
        if [[ -z "$main" ]]; then
            while IFS= read -r line; do
                [[ "$line" == '- 주 설정 파일: '* ]] || continue
                main+="${main:+$'\n'}${line#*: }"
            done <<< "${ap_details:-}"
        fi
        if [[ -z "$main" ]]; then main="${ap_default:-}"; fi
        if [[ -z "$main" ]]; then
            for path in /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /usr/local/apache*/conf/httpd.conf; do
                [[ ! -f "$path" ]] || main+="${main:+$'\n'}$path"
            done
        fi
    else
        main="${ng_main:-${CIIP_NGINX_CONFIG:-/etc/nginx/nginx.conf}}"
    fi
    while IFS= read -r path; do
        [[ "$path" == /* ]] || continue
        root=${path%/*}
        if [[ "$product" == Apache ]]; then
            if [[ -n "${ap_root:-}" ]]; then root="$ap_root"
            elif [[ "$root" == */conf ]]; then root=${root%/conf}; fi
            if [[ "$mode" == 04 ]]; then
                for folder in "$root"/mods-*/autoindex.{load,conf} "$root"/conf*/autoindex.conf "$root"/conf/extra/httpd-autoindex.conf; do
                    [[ ! -e "$folder" ]] || wn_stat "$folder" -ld
                done
            fi
        fi
        wn_walk "$path" 0
    done <<< "$main"
    if [[ "$visited" == $'\n' ]]; then printf -- '- 참고 %s 설정: 확인 불가\n' "$product"; fi
    if [[ "$product" == Apache && "$mode" == 04 ]]; then
        visited="${visited%$'\n'}"
        wn_show 'Include 설정 파일' "${visited#$'\n'}"
        while IFS= read -r path; do
            [[ -n "$path" ]] || continue
            folder=${path%/*}
            [[ "$folders" == *$'\n'"$folder"$'\n'* ]] || folders+="$folder"$'\n'
        done <<< "$visited"
        folders="${folders%$'\n'}"
        wn_show '설정 폴더' "${folders#$'\n'}"
    fi
}

wn_permissions() {
    local product="$1" path prefix
    shift
    wn_paths "$@"
    if [[ "$product" == Nginx ]]; then
        prefix=${ng_prefix:-}
        if [[ -z "$prefix" && "${ng_main:-}" == */conf/nginx.conf ]]; then prefix=${ng_main%/conf/nginx.conf}; fi
        if [[ -z "$prefix" && "${CIIP_NGINX_CONFIG:-}" == /*/nginx.conf ]]; then prefix=${CIIP_NGINX_CONFIG%/nginx.conf}; fi
        if [[ "${ng_main:-}" == /*/nginx.conf && "${ng_main%/*}" != "$prefix" && -d "${ng_main%/*}/sites-available" ]]; then
            for path in "${ng_main%/*}"/sites-available/*; do
                [[ -f "$path" ]] || continue
                wn_text Nginx all "$path" 'sites-available'
            done
        fi
        if [[ "$prefix" != /* || "$prefix" == / ]]; then printf -- '- 참고 Nginx 설치 폴더: 확인 불가\n'; return; fi
        wn_stat "$prefix" -al
        if [[ -d "$prefix/sites-available" ]]; then
            for path in "$prefix"/sites-available/*; do
                [[ -f "$path" ]] || continue
                wn_text Nginx all "$path" 'sites-available'
            done
        fi
        wn_text Nginx all "${prefix%/}/html/index.html" '시작 페이지'
    fi
}

wn_tomcat() {
    local mode="${ITEM_ID#WEB-}" root="${tc_base:-${CATALINA_BASE:-${CATALINA_HOME:-}}}" file
    if [[ -z "$root" && $# -gt 0 && "$1" == */conf/*.xml ]]; then root=${1%/conf/*}; fi
    if [[ -z "$root" && ( "$mode" == 16 || $# == 0 ) ]]; then
        if [[ -f "${SCRIPT_DIR:-.}/lib/running_scope.sh" ]] && source "${SCRIPT_DIR:-.}/lib/running_scope.sh"; then
            if tc_select_base; then root="${tc_base:-}"; fi
        fi
    fi
    case "$mode" in
        01|02|17)
            for file in "$@"; do
                if [[ -e "$file" || -L "$file" ]] || (( $# == 1 )); then wn_text Tomcat all "$file" 'XML 원문'; fi
            done
            return ;;
        15)
            if [[ "$root" != /* || "$root" == / ]]; then printf -- '- 참고 Context: 확인 불가\n'; return; fi
            set -- "$root/conf/context.xml"
            for file in "$root"/conf/Catalina/localhost/*.xml; do
                [[ -e "$file" || -L "$file" ]] || continue
                set -- "$@" "$file"
            done
            wn_stat "$root/conf/Catalina/localhost" -ld ;;
        16) set -- "${root:+$root/conf/server.xml}" ;;
    esac
    if (( ! $# )); then set -- "${root:+$root/conf/server.xml}"; fi
    for file in "$@"; do
        if [[ "$mode" == 13 ]]; then
            wn_stat "$file" -ld
            if [[ "$file" == */server.xml || "$file" == server.xml ]]; then wn_text Tomcat all "$file" 'server.xml'; fi
        fi
        wn_text Tomcat "$mode" "$file" 'Tomcat XML 행'
    done
    if [[ "$mode" == 13 && "$root" == /* ]] && ! command -v xsltproc >/dev/null; then
        for file in "$root"/conf/{web,context}.xml "$root"/conf/Catalina/localhost/*.xml; do
            [[ ! -f "$file" ]] || wn_text Tomcat all "$file" 'XML 판독기 미설치'
        done
    fi
}
