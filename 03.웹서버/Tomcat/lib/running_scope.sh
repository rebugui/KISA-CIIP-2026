#!/bin/bash
# Tomcat JVM arguments are data only. Never source or execute installation files.
tc_note() { tc_details+="${tc_details:+$'\n'}- $*"; }
tc_unknown() { tc_partial=1; tc_note "$*: 확인 불가"; }

# Any user can write any path in a command line. Accept it from root or this user,
# or when root or the process owner owns the directory.
tc_owned_path() {
    local -a web_source=(ls -Lnd "$2")
    owner=""
    [[ "$1" != 0 && "$1" != "$EUID" ]] || return 0
    owner=$(ciip_web_filter awk 'NR==1 && $1~/^d/ && $3~/^[0-9]+$/ {print $3}' 2>/dev/null) || owner=""
    [[ "$1" != '?' && ( "$owner" == 0 || "$owner" == "$1" ) ]]
}

# A finding or a clean result from an installation that is not running needs a review.
tc_other_installation() {
    [[ -n "${tc_other:-}" && ( "$1" == GOOD || ( "$1" == VULNERABLE && "$tc_running" == 1 ) ) ]] || return 1
    if (( tc_running && tc_unread )); then
        summary="실행 중인 Tomcat의 경로를 확인하지 못했습니다. 환경변수로 지정한 경로가 실행 중인 경로인지 확인하세요."
    elif (( tc_running )); then
        summary="환경변수로 지정한 경로가 실행 중인 Tomcat의 경로와 다릅니다. 실행 중인 경로를 CATALINA_BASE로 지정해 다시 점검하세요."
    else
        summary="실행 중인 Tomcat을 조회하지 못했습니다. 환경변수로 지정한 경로가 실행 중인 경로인지 확인하세요."
    fi
}

tc_select_base() {
    local rows row base="" logging="" home="" count=0 uid owner="" process_uid=""
    local -a web_source=(ps -e -ww -o uid= -o args=)
    tc_details="" tc_partial=0 tc_running=0 tc_ambiguous=0 tc_logging="" tc_home="" tc_uid="" tc_other="" tc_unread=0
    tc_running_bases=()
    if ! rows=$(ciip_web_filter awk '
        NF { seen=1 }
        {
            start=($1 ~ /^[0-9]+$/ ? 2 : 1)
                if ($start !~ /(^|\/)java$/) next
            b=l=h=""; found=bad=0
            for(i=start+1;i<=NF;i++) {
                if ($i=="org.apache.catalina.startup.Bootstrap") {
                    if ($(i+1)!="stop") found=1
                    continue
                }
                if ($i=="-config") bad=1
                if ($i ~ /^-Dcatalina.base=/) {
                    if (b!="" && b!=substr($i,index($i,"=")+1)) bad=1
                    b=substr($i,index($i,"=")+1)
                    if (i<NF && $(i+1) !~ /^-/ && $(i+1)!="org.apache.catalina.startup.Bootstrap") bad=1
                }
                if ($i ~ /^-Dcatalina.home=/) h=(h!="" || (i<NF && $(i+1) !~ /^-/ && $(i+1)!="org.apache.catalina.startup.Bootstrap") ? "?" : substr($i,index($i,"=")+1))
                if ($i ~ /^-Djava.util.logging.config.file=/) l=substr($i,index($i,"=")+1)
            }
                if(found) print (start==2 ? $1 : "?") "\t" (bad || b=="" ? "?" : b) "\tv" l "\tv" h
        }
        END { if(!seen) exit 1 }' 2>/dev/null); then
        tc_ambiguous=1
        tc_unknown 'Tomcat 프로세스 조회'
    elif [[ -z "$rows" ]]; then
        tc_note 'Tomcat: 실행 중이 아님'
    else
        tc_running=1
        while IFS=$'\t' read -r uid row logging home; do
            count=$((count+1))
            tc_note "실행 중인 catalina.base: $row (UID $uid)"
            process_uid=$uid
            tc_logging=${logging#v}
            tc_home=${home#v}
            base=$row
            tc_running_bases+=("$row")
            if [[ -n "${CIIP_REFERENCE_MAIN:-}" ]]; then tc_note_uids+=("$uid"); fi
        done <<< "$rows"
        tc_uid=$process_uid
        if (( count == 1 )) && [[ "$base" == /* && "$base" != / && "$base" != *[[:cntrl:]]* ]]; then
            if ! tc_owned_path "$process_uid" "$base"; then
                tc_ambiguous=1
                tc_unknown "프로세스 UID $process_uid 및 경로 소유자 ${owner:-미확인} 일치 여부"
            fi
            if (( ! tc_ambiguous )); then CATALINA_BASE=${base%/}; fi
        else
            tc_ambiguous=1
            tc_unknown "인스턴스 범위 ($count개)"
        fi
        tc_home=${tc_home%/}
        if (( tc_ambiguous )) || [[ "$tc_home" != /* || "$tc_home" == *[[:cntrl:]]* ]] ||
           ! tc_owned_path "$process_uid" "$tc_home"; then tc_home=""; fi
    fi
    tc_base=${CATALINA_BASE:-${CATALINA_HOME:-}}
    # An installation that is not running says nothing about the ones that are.
    # Without a process list nobody knows which one is running.
    if (( ! tc_running && tc_ambiguous )); then tc_other=$tc_base; fi
    if (( tc_running && tc_ambiguous )) && [[ -n "$tc_base" ]]; then
        tc_other=$tc_base
        for row in "${tc_running_bases[@]}"; do
            if [[ "$row" != /* ]]; then tc_unread=1; fi
            if [[ "$tc_base" -ef "$row" ]]; then tc_other=""; fi
        done
        if [[ -n "$tc_other" ]]; then
            row="실행 중인 Tomcat의 경로와 다름"
            if (( tc_unread )); then row="실행 중인 Tomcat의 경로인지 확인 불가"; fi
            tc_note "환경변수로 지정한 경로: $tc_other ($row)"
        fi
    fi
    tc_base=${tc_base%/}
    if (( tc_ambiguous )); then tc_base=""; fi
    if [[ "$tc_base" != /* || "$tc_base" == *[[:cntrl:]]* ]]; then
        tc_base=""
        tc_unknown '설정 기준 경로'
    else
        tc_note "설정 기준 경로: $tc_base"
    fi
}

tc_read_server() {
    tc_inventory=""
    [[ -n "$tc_base" ]] || return 1
    tc_server=$tc_base/conf/server.xml
    if ! tc_inventory=$(tomcat_facts inventory "$tc_server") ||
       [[ "${tc_inventory%%$'\n'*}" != ROOT$'\t'Server$'\t' ]]; then
        tc_unknown "$tc_server"
        tc_inventory=""
        return 1
    fi
}

# Follow the only Realm of server.xml to its user file (tc_users). Succeeds only when
# that Realm covers every host. A Realm inside a Context is the caller's check.
tc_linked_users() {
    local tag line name path extra ref="" realms=0 resources=0 engines=0 nested=1 hosts=0 file=""
    tc_users=""
    [[ -n "${tc_inventory:-}" ]] || return 1
    while IFS=$'\t' read -r tag line name path extra; do
        case "$tag" in
            BASE) hosts=$((hosts+1)) ;;
            DEPLOYMENT) return 1 ;;
            SCOPE) engines=$line nested=$name; [[ "$path" == 0 ]] || return 1 ;;
            REALM)
                case "$name" in
                    *.UserDatabaseRealm) realms=$((realms+1)); ref=${path#v}; ref=${ref:-UserDatabase} ;;
                    *.MemoryRealm) realms=$((realms+1)); file=${extra#v}; file=${file:-conf/tomcat-users.xml} ;;
                    *.LockOutRealm|*.CombinedRealm) ;;
                    *) return 1 ;;
                esac ;;
            USERS)
                if [[ -n "$ref" && "${name#v}" == "$ref" ]]; then resources=$((resources+1)); file=${path#v}; fi ;;
        esac
    done <<< "$tc_inventory"
    (( realms == 1 && engines == 1 )) && (( hosts == 1 || ! nested )) || return 1
    [[ -z "$ref" || "$resources" == 1 ]] && [[ -n "$file" && "$file" != *'$'* ]] || return 1
    [[ "$file" == /* ]] || file=$tc_base/$file
    tc_users=$file
}

tc_app() {
    local dir=$1 host=$2 defaults=$3 entry
    if [[ ! -d "$dir" || -L "$dir" || ! -r "$dir" || ! -x "$dir" || "$dir" == *[[:cntrl:]]* ]]; then
        tc_unknown "배포 경로 $dir"
        return
    fi
    tc_note "Host $host 애플리케이션: $dir"
    tc_apps+=("$dir")
    tc_defaults+=("$defaults")
    case "${dir##*/}" in manager|host-manager|manager##*|host-manager##*) tc_manager=1 ;; esac
    for entry in "$dir/META-INF" "$dir/WEB-INF" "$dir/WEB-INF/lib" "$dir/WEB-INF/classes"; do
        if [[ -L "$entry" || ( -e "$entry" && ( ! -d "$entry" || ! -r "$entry" || ! -x "$entry" ) ) ]]; then
            tc_unknown "$entry"
        fi
    done
    for entry in "$dir"/WEB-INF/{lib,classes}/*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        tc_dynamic=1; break
    done
    entry=$dir/META-INF/context.xml
    if [[ -e "$entry" || -L "$entry" ]]; then tc_contexts+=("$entry"); fi
}

# Only appBase itself may be a link. Inspect the same physical directory throughout.
tc_app_link() {
    local link=$1 physical
    if ! physical=$(tomcat_physical_directory "$link" 2>/dev/null) ||
       [[ "$physical" != /* || "$physical" == / || "$physical" == *[[:cntrl:]]* ||
          ! "$link" -ef "$physical" || ! -r "$physical" || ! -x "$physical" ]]; then
        tc_unknown "appBase 링크 $link → ${physical:-대상 미확인} (대상 경로 해석 또는 읽기 실패)"
        return 1
    fi
    tc_note "appBase 링크 $link → $physical"
    printf -v "$2" '%s' "$physical"
}

# Collect descriptors from linked Host roots before checking the full file list.
tc_auto_descriptors() {
    local base=$1 mode=$2 facts tag app rest root
    local -a roots=()
    tc_files=() tc_link_paths=""
    facts=$(tomcat_facts hosts "$base/conf/server.xml" 2>/dev/null) || facts=""
    while IFS=$'\t' read -r tag app rest; do
        [[ "$tag" == HOST ]] || continue
        app=${app#v}
        root=${app:-webapps}
        [[ "$root" != *'$'* && "$root" != *[[:cntrl:]]* ]] || continue
        [[ "$root" == /* ]] || root=$base/$root
        if [[ -L "$root" ]]; then
            tc_app_link "$root" root || continue
            tc_link_paths+=$'\n'"${app:-webapps}"$'\t'"$root"
            roots+=("$root")
        elif [[ "$root" == "$base/webapps" ]]; then
            roots+=("$root")
        fi
    done <<< "$facts"
    if [[ -z "$tc_link_paths" && ! -L "$base/webapps" ]]; then roots=("$base/webapps"); fi
    for root in ${roots[@]+"${roots[@]}"}; do
        if [[ "$mode" == context ]]; then tc_files+=("$root"/*/META-INF/context.xml)
        else tc_files+=("$root"/*/WEB-INF/web.xml); fi
    done
}

tc_inventory_apps() {
    local tag line engine host app xml limited directory entry file nested name external
    local seen=0 link
    tc_apps=() tc_contexts=() tc_defaults=() tc_manager=0 tc_dynamic=0 tc_default_root=0
    tc_read_server || return 0
    tc_contexts=("$tc_server" "$tc_base/conf/context.xml")
    while IFS=$'\t' read -r tag line engine host app xml limited; do
        case "$tag" in
            REALM) tc_note "$tc_server:$line Realm: ${engine#v} resourceName=${host#v}"; continue ;;
            DEPLOYMENT)
                tc_unknown "$tc_server:$line 별도 Context 적용 범위"
                tc_manager=1
                continue ;;
            BASE) seen=1 ;;
            *) continue ;;
        esac
        engine=${engine#v}; host=${host#v}; app=${app#v}; xml=${xml#v}
        app=${app:-webapps}
        tc_note "$tc_server:$line Host $host appBase=$app"
        if [[ ! "$engine" =~ ^[[:alnum:]_-]+$ || ! "$host" =~ ^[[:alnum:]_-][[:alnum:]._-]*$ ||
              "$app$xml" == *'$'* || "$limited" != false ]]; then
            tc_unknown "Host $host 배포 설정"
            continue
        fi
        [[ "$app" == /* ]] || app=$tc_base/$app
        link=""
        if [[ -L "$app" ]]; then
            link=$app
            tc_app_link "$app" app || continue
        fi
        directory=${xml:-conf/$engine/$host}
        [[ "$directory" == /* ]] || directory=$tc_base/$directory
        external=0
        if [[ -d "$directory" && -r "$directory" && -x "$directory" && ! -L "$directory" ]]; then
            tomcat_record_entries "$directory"
            if [[ -e "$directory/context.xml.default" ]]; then tc_contexts+=("$directory/context.xml.default"); fi
            for file in "$directory"/*.xml "$directory"/.*.xml; do
                [[ -e "$file" || -L "$file" ]] || continue
                tc_contexts+=("$file")
                name=${file##*/}; name=${name%.xml}
                case "$name" in manager|host-manager) tc_manager=1 ;; ROOT) external=1 ;; esac
                if nested=$(tomcat_facts host-context "$file") && [[ "$nested" == *$'\nDEPLOY\tv'* ]]; then
                    entry=${nested#*$'\nDEPLOY\tv'}
                    if [[ "$entry" == *'$'* || -z "$entry" ]]; then tc_unknown "$file"; continue; fi
                    [[ "$entry" == /* ]] || entry=$app/$entry
                    tc_app "$entry" "$host" "$directory"
                elif [[ ! -d "$app/$name" || "${nested%%$'\n'*}" != ROOT$'\t'Context$'\t' ]]; then
                    tc_unknown "$file"
                fi
            done
        elif [[ -n "$xml" || -e "$directory" || -L "$directory" ||
                ( -d "${directory%/*}" && ! -x "${directory%/*}" ) || ! -x "$tc_base/conf" ]]; then
            tc_unknown "$directory"
            external=1
        fi
        if [[ ! -d "$app" || ! -x "$app" || ! -r "$app" || -L "$app" ]]; then
            tc_unknown "$app"; continue
        fi
        tomcat_record_entries "$app"
        for entry in "$app"/* "$app"/.[!.]* "$app"/..?*; do
            [[ -e "$entry" || -L "$entry" ]] || continue
            case "$entry" in
                *.[Ww][Aa][Rr]) tc_unknown "WAR $entry"; continue ;;
                */ROOT) if (( external )); then continue; fi
                    if [[ "$app" -ef "$tc_base/webapps" && -d "$entry" && ! -L "$entry" &&
                          "$tc_inventory" != *$'\nDEPLOYMENT'* ]]; then tc_default_root=1; fi ;;
            esac
            [[ -d "$entry" || -L "$entry" ]] || continue
            tc_app "$entry" "$host" "$directory"
        done
        if [[ -n "$link" && ! "$link" -ef "$app" ]]; then tc_unknown "appBase 링크 대상 변경 $link"; fi
    done <<< "$tc_inventory"
    if (( ! seen )); then tc_unknown 'Host 목록'; fi
}

# Keep each application's mappings separate. Later local declarations override
# defaults with the same servlet name or URL, never another application's.
tc_effective_web() {
    local mode=$1 index dir file facts records="" common="" block response unknown_count omitted major
    local -a files
    tc_inventory_apps
    tc_enabled=0 tc_checked=0 tc_secure_apps=0 tc_constraints=0 tc_code=0 tc_version=""
    if [[ -z "$tc_base" ]]; then return 0; fi
    for file in "${tc_contexts[@]}"; do
        [[ "$file" != "$tc_server" ]] || continue
        if ! facts=$(tomcat_facts inventory "$file") || [[ "$facts" != ROOT$'\t'Context$'\t'* || "$facts"$'\n' == *$'\nDEPLOYMENT\t'*$'\ttrue\n'* ]]; then
            tc_unknown "$file 적용 범위"
        fi
        # Resources can add a library folder from outside the application.
        if [[ "$mode" != transport && "$facts" == *$'\nLIBRARY\t'* ]]; then tc_dynamic=1; fi
    done
    if (( tc_dynamic )); then
        # The guideline judges the settings in web.xml. Code can also register these servlets.
        if [[ "$mode" == transport ]]; then tc_unknown '동적 매핑 및 WEB-INF 라이브러리'
        elif [[ "$mode" == ssi ]] && tomcat_unprivileged "${tc_contexts[@]}"; then
            tc_note 'WEB-INF 라이브러리 또는 클래스: 있음 (SSI 실행에 필요한 privileged Context 없음)'
        else
            tc_note 'WEB-INF 라이브러리 또는 클래스: 있음 (라이브러리의 web-fragment.xml이나 Java 코드로 켠 설정은 확인하지 않음)'
            tc_code=1
        fi
    fi
    file=$tc_base/conf/web.xml
    if facts=$(tomcat_facts effective-web "$file") && [[ "$facts" == ROOT$'\t'web-app$'\t'* ]]; then
        common="SOURCE"$'\t'"$file"$'\n'"$facts"$'\n'
        tc_checked=1
    else tc_unknown "$file"; fi
    if [[ -z "${tc_apps[0]:-}" ]]; then tc_unknown '배포된 앱의 적용 범위'; return 0; fi
    for index in "${!tc_apps[@]}"; do
        dir=${tc_apps[index]}
        block=$common
        # A later file wins: Tomcat uses tomcat-web.xml only where web.xml says nothing.
        files=("${tc_defaults[index]}/web.xml.default" "$dir/WEB-INF/tomcat-web.xml" "$dir/WEB-INF/web.xml")
        for file in "${files[@]}"; do
            if [[ ! -e "$file" && ! -L "$file" ]]; then
                if [[ "$file" == "$dir/WEB-INF/web.xml" ]]; then
                    # web.xml is optional: such an application runs with the shared settings.
                    if [[ "$mode" != transport && ( ( ! -e "$dir/WEB-INF" && ! -L "$dir/WEB-INF" ) || -x "$dir/WEB-INF" ) ]]; then tc_note "$file: 없음 (공통 web.xml 설정 적용)"; continue; fi
                    tc_unknown "$file"; block=""; break
                fi
                continue
            fi
            if ! facts=$(tomcat_facts effective-web "$file") || [[ "$facts" != ROOT$'\t'web-app$'\t'* ]]; then
                tc_unknown "$file"; block=""; break
            fi
            tc_checked=$((tc_checked+1))
            block+="SOURCE"$'\t'"$file"$'\n'"$facts"$'\n'
        done
        [[ -n "$block" ]] || continue
        records+="APP"$'\t'"$dir"$'\n'"$block"
    done
    if ! response=$(LC_ALL=C awk -F '\t' '
        function doubt() {
            if ((app,file) in doubted) return
            doubted[app,file]=1; unsure[app]=unsure[app] (unsure[app]==""?"":", ") file
        }
        $1=="APP" { app=$2; next }
        $1=="SOURCE" {
            file=$2
            layer=(file ~ /\/WEB-INF\/web\.xml$/ ? 3 : file ~ /\/WEB-INF\/tomcat-web\.xml$/ ? 2 : 1)
            next
        }
        $1=="UNSURE" {
            if (mode!="transport" && ($2=="servlet" || $2==(mode=="listings"?"param":mode=="ssi"?"filter":""))) doubt()
            next
        }
        $1=="DEF" {
            # Within a layer a later definition replaces an earlier one. Layers are merged below.
            key=app SUBSEP $3 SUBSEP $4 SUBSEP layer
            cls[key]=$5; source[key]=file ":" $2
            delete setting[key]; delete place[key]
        }
        $1=="LISTING" {
            key=app SUBSEP $3 SUBSEP $4 SUBSEP layer
            # Tomcat keeps the first of repeated parameters.
            if (key in place) { if (mode=="listings") doubt(); next }
            setting[key]=tolower($5); place[key]=file ":" $2
        }
        $1=="USE" {
            key=app SUBSEP $3 SUBSEP $4
            url=app SUBSEP $3 SUBSEP $5
            if ($3=="filter") url=url SUBSEP $4
            uses++; use_key[uses]=key; use_url[uses]=url; use_layer[uses]=layer; use_place[uses]=file ":" $2
        }
        $1=="TRANSPORT" && mode=="transport" {
            rules++
            if ($3=="/*" && $4=="CONFIDENTIAL" && $5=="false") secure[app]=1
            else other[app]=1
            print "- " file ":" $2 " " app " url-pattern=" $3 " transport-guarantee=" $4
        }
        END {
            # Tomcat drops a mapping when a stronger file maps the same URL or the same servlet.
            for (layer=3;layer>=1;layer--) for (i=1;i<=uses;i++) {
                key=use_key[i]; url=use_url[i]
                if (use_layer[i]!=layer || mapped[key]>layer || taken[url]>layer) continue
                targets[url]=key; mapping[url]=use_place[i]; mapped[key]=layer; taken[url]=layer
            }
            for (url in targets) {
                key=targets[url]; split(key,a,SUBSEP); split(url,b,SUBSEP)
                type=val=origin=set_at=""; none=1
                for (layer=1;layer<=3;layer++) {
                    if (cls[key,layer]!="") type=cls[key,layer]
                    if ((key,layer) in source) origin=source[key,layer]
                    if ((key,layer) in place) { none=0; val=setting[key,layer]; set_at=place[key,layer] }
                }
                dav=(type=="org.apache.catalina.servlets.WebdavServlet")
                if (mode=="listings" && (dav || type=="org.apache.catalina.servlets.DefaultServlet")) {
                    # An omitted value is off in Tomcat 7 and later. The caller checks the version.
                    if (val=="true") active++
                    else if (none) omitted++
                    else if (val!="false") unknown++
                    label=(val=="true"?"켜짐":val=="false"?"꺼짐":none?"listings 설정 없음":val==""?"확인 필요 (listings 값 미확인)":"확인 필요 (" val ")")
                    print "- " (none?origin:set_at) " " a[1] " " a[3] " 디렉터리 목록 표시: " label " 매핑 " mapping[url] " " b[3]
                } else if ((mode=="dav" && dav) || (mode=="ssi" && type=="org.apache.catalina.ssi." (a[2]=="filter"?"SSIFilter":"SSIServlet"))) {
                    active++
                    print "- " origin " " a[1] " " a[3] " " type " 매핑 " mapping[url] " " b[3]
                }
                if (type=="" && mode!="transport") unknown++
            }
            # A reviewer reads files whose declarations Tomcat may understand in another way.
            for (app in unsure) {
                unknown++; print "- " app " 자동으로 판독하지 못하는 " (mode=="ssi"?"서블릿이나 필터":"서블릿") " 선언: 확인 필요 (" unsure[app] ")"
            }
            for (app in secure) if (!other[app]) full++
            print active+0,unknown+0,full+0,rules+0,omitted+0
        }' mode="$mode" <<< "$records"); then
        tc_unknown '배포 서술자 해석'; return
    fi
    read -r tc_enabled unknown_count tc_secure_apps tc_constraints omitted <<< "${response##*$'\n'}"
    if (( unknown_count )); then tc_unknown '서블릿 등록 또는 매핑'; fi
    if [[ "$response" == *$'\n'* ]]; then tc_details+=$'\n'"${response%$'\n'*}"; fi
    if (( omitted )); then
        file=$tc_home
        if (( ! tc_running )); then file=${CATALINA_HOME:-$tc_base}; fi
        file=${file%/}
        files=("$file")
        # Tomcat loads the classes below catalina.base first.
        if [[ -e "$tc_base/lib/catalina.jar" || -L "$tc_base/lib/catalina.jar" ]]; then files+=("$tc_base"); fi
        for file in "${files[@]}"; do
            if [[ "$file" != /* || "$file" == *[[:cntrl:]]* ]] || ! major=$(tomcat_installed_major "$file"); then tc_version=""; break; fi
            if [[ -z "$tc_version" ]] || (( major < tc_version )); then tc_version=$major; fi
        done
        if [[ -z "$tc_version" ]]; then
            tc_unknown 'listings를 적지 않은 서블릿의 기본값 (설치본이 Tomcat 7 이상인지)'
        elif (( tc_version < 7 )); then
            tc_partial=1
            tc_note "설치본 버전: Tomcat $tc_version (listings를 적지 않은 서블릿의 기본값 확인 필요)"
        else
            tc_note "설치본 버전: Tomcat $tc_version (listings를 적지 않으면 꺼짐)"
        fi
    fi
}

tc_mapping_result() {
    local mode=$1 label=$2
    tc_select_base
    tc_effective_web "$mode"
    result=MANUAL status=수동진단
    summary="$label 설정의 적용 범위를 확인하세요."
    if (( tc_enabled )); then
        result=VULNERABLE status=취약
        summary="$label 설정이 활성화된 매핑을 확인했습니다."
    elif (( ! tc_partial && tc_checked )); then
        result=GOOD status=양호
        summary="전체 배포 서술자에 활성 $label 매핑이 없습니다."
        if [[ -n "$tc_version" ]]; then summary+=" listings를 적지 않은 서블릿은 Tomcat 7 이상의 기본값인 꺼짐으로 판정했습니다."; fi
        if (( tc_code )); then summary+=" 앱 라이브러리의 web-fragment.xml이나 Java 코드로 켠 설정은 확인하지 않았습니다."; fi
    elif (( ! tc_checked )) && [[ "$mode" == dav ]]; then
        summary="WebDAV 매핑 정보를 자동 수집하지 못했습니다. $summary"
    fi
    evidence=$tc_details
    if (( tc_checked )); then
        evidence+=$'\n'"- 확인한 배포 서술자: ${tc_checked}개"
        evidence+=$'\n'"- $label 활성: ${tc_enabled}건"
    fi
}

tc_loopback_address() {
    local address=$1 zeros
    if [[ "$address" == '['*']' ]]; then address=${address:1:${#address}-2}; fi
    if [[ "$address" =~ ^(0{1,4}:){7}0{0,3}1$ ]]; then return 0; fi
    if [[ "$address" =~ ^((0{1,4}:)*0{1,4})?::(0{1,4}:)*0{0,3}1$ ]]; then
        zeros=${address//[^:]/}
        [[ "$address" == ::* ]] && zeros=${zeros%:}
        (( ${#zeros} <= 7 ))
        return
    fi
    [[ "$1" =~ ^127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 ))
}

tc_transport() {
    local check=$1 facts tag line service address port ssl redirect proxy cert tls_text cert_text
    local tls=0 plain=0 front=0 loopback=1 public_plain=0 ports=" " redirects="" missing=0
    tc_select_base
    result=MANUAL status=수동진단
    summary="실제 HTTP 및 TLS 연결 경로와 앞단 서버의 역할을 확인하세요."
    if [[ -z "$tc_base" ]] || ! facts=$(tomcat_facts connectors "$tc_base/conf/server.xml") ||
       [[ "$facts" != ROOT$'\t'Server$'\t'* ]]; then
        tc_unknown 'server.xml Connector'
        summary="server.xml의 Connector 설정을 자동 수집하지 못했습니다. $summary"
        evidence=$tc_details
        return
    fi
    while IFS=$'\t' read -r tag line service address port ssl redirect proxy cert; do
        case "$tag" in
            FRONT)
                if [[ "$line" == true ]]; then front=1; fi
                if [[ "$service" != 1 ]]; then tc_unknown '여러 Service 간 연결 관계'; fi
                continue ;;
            HTTP) ;;
            *) continue ;;
        esac
        service=${service#v}; address=${address#v}; port=${port#v}
        ssl=${ssl#v}; redirect=${redirect#v}
        case "$ssl" in
            [Tt][Rr][Uu][Ee]) tls_text=켜짐 ;;
            [Ff][Aa][Ll][Ss][Ee]) tls_text=꺼짐 ;;
            '') tls_text='꺼짐 (기본값)' ;;
            *) tls_text='확인 불가' ;;
        esac
        case "$cert" in
            true) cert_text=있음 ;;
            false) cert_text=없음 ;;
            *) cert_text='확인 불가' ;;
        esac
        tc_note "$tc_base/conf/server.xml:$line Service $service Connector ${address:-*}:${port:-미지정} TLS: $tls_text, 전환 포트: ${redirect:-미지정}, 인증서 설정: $cert_text"
        if [[ "$proxy" == true ]]; then front=1; fi
        tc_loopback_address "$address" || loopback=0
        if [[ ! "$port" =~ ^[0-9]{1,5}$ || "$address" == *'$'* ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
            tc_unknown 'Connector 주소 또는 포트'; continue
        fi
        case "$ssl" in
            [Tt][Rr][Uu][Ee])
                tls=$((tls+1))
                ports+="$port "
                if [[ "$cert" != true ]]; then tc_unknown "포트 $port 인증서"; fi ;;
            ''|[Ff][Aa][Ll][Ss][Ee])
                plain=$((plain+1))
                if tc_loopback_address "$address"; then
                    tc_note "루프백 전용 HTTP 수신 주소: $address (포트 $port)"
                else
                    public_plain=1
                fi
                if [[ "$redirect" =~ ^[0-9]{1,5}$ ]]; then redirects+=" $redirect"; else missing=1; fi ;;
            *) tc_unknown 'SSLEnabled 적용값' ;;
        esac
    done <<< "$facts"
    if (( loopback && plain+tls )); then front=1; fi
    if (( front )); then tc_note '앞단 TLS 처리 가능성: 있음'; fi
    if (( plain && ! front )) && [[ "$check" == redirect || "$tls" != 0 ]]; then
        tc_effective_web transport
        for redirect in $redirects; do
            if [[ "$ports" != *" $redirect "* ]]; then missing=1; fi
        done
        if (( ! tc_partial && ! missing && tc_secure_apps )) && (( tc_secure_apps == ${#tc_apps[@]} )); then
            result=GOOD status=양호
            summary="모든 앱의 전체 경로에 CONFIDENTIAL 제약이 있으며 redirectPort가 TLS Connector와 일치합니다."
        elif (( ! tc_partial && ! tc_constraints )); then
            if (( ! public_plain )); then
                summary="루프백 전용 HTTP Connector의 앞단 TLS 처리 여부를 확인하세요."
            elif [[ "$check" == tls ]]; then
                summary="TLS와 평문 HTTP Connector가 함께 있습니다. 실제 서비스의 TLS 적용 범위를 확인하세요."
            else
                result=VULNERABLE status=취약
                summary="HTTP Connector가 있으나 앱의 HTTPS 전환 제약이 없습니다."
            fi
        fi
    elif [[ "$check" == tls ]] && (( ! tc_partial )); then
        if (( tls && ! plain )); then
            result=GOOD status=양호
            summary="모든 HTTP Connector에 TLS 및 인증서 설정이 있습니다."
        elif (( plain && ! tls && ! front )); then
            result=VULNERABLE status=취약
            summary="일반 HTTP Connector만 있고 TLS 처리 설정이 없습니다."
        fi
    fi
    tc_note '확인 범위: Connector 및 배포 설정, 실제 응답 미확인'
    evidence=$tc_details
}
