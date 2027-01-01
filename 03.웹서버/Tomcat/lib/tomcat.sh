#!/bin/bash
# Read narrowly scoped facts from local Tomcat XML with the system XML tools.
# Descriptors containing DTDs and unsupported encodings require manual review.
source "$SCRIPT_DIR/lib/web_xml.sh" || return 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1

declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

declare -F command_value >/dev/null || command_value() { command_exec "$@"; }

tomcat_physical_directory() {
    ciip_web_directory "$1" physical
}

# Report the directory entries visible to the Bash glob, without changing the inspection loop.
tomcat_record_entries() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local tmp entry rc=0
    tmp=$(ciip_web_temp) || return 125
    for entry in "$1"/*; do
        if [[ -e "$entry" || -L "$entry" ]]; then
            printf '%s\n' "$entry" || { rc=125; break; }
        else rc=1; fi
    done > "$tmp" || rc=$?
    command_raw "for entry in $(command_quote "$1")/*; do [[ -e \"\$entry\" || -L \"\$entry\" ]] && printf '%s\\n' \"\$entry\"; done" "$tmp" "$rc"
    rm -f -- "$tmp" || true
    (( rc != 125 )) || ciip_web_failure
}

tomcat_facts() {
    web_xml_facts "$SCRIPT_DIR/lib/tomcat_facts.xsl" "$@"
}

# 0 only when every Context file was read and none turns privileged on.
tomcat_unprivileged() {
    local file facts
    for file in "$@"; do
        facts=$(tomcat_facts privileged "$file") && [[ "$facts" =~ ^ROOT$'\t'(Server|Context)$'\t' ]] || return 1
        [[ "$facts" != *$'\nPRIVILEGED\t'* ]] || return 1
    done
}

# Version line of an installation, read from its files. Nothing there is executed.
tomcat_installed_info() {
    local home="$1" info=""
    if [[ -r "$home/lib/catalina.jar" ]] && command -v unzip >/dev/null 2>&1; then
        info="$(command_exec unzip -p "$home/lib/catalina.jar" org/apache/catalina/util/ServerInfo.properties 2>/dev/null |
            grep -E '^server\.info=')" || info=""
    fi
    if [[ -z "$info" && -f "$home/RELEASE-NOTES" && -r "$home/RELEASE-NOTES" ]]; then
        info="$(command_exec grep -m1 -E 'Apache Tomcat Version [0-9]+' "$home/RELEASE-NOTES" 2>/dev/null)" || info=""
    fi
    printf '%s' "$info"
}

# Lowest major version that the files of an installation name. Fails when none names one.
# server.info can be edited to hide the version, so RELEASE-NOTES is read as well.
tomcat_installed_major() {
    local home="$1" info notes="" line major=""
    info="$(tomcat_installed_info "$home")"
    if [[ -f "$home/RELEASE-NOTES" && -r "$home/RELEASE-NOTES" ]]; then
        notes="$(command_exec grep -m1 -E 'Apache Tomcat Version [0-9]+' "$home/RELEASE-NOTES" 2>/dev/null)" || notes=""
    fi
    for line in "$notes" "$info"; do
        [[ "$line" =~ Apache\ Tomcat(/|\ Version\ )([0-9]{1,2})\. ]] || continue
        if [[ -z "$major" ]] || (( 10#${BASH_REMATCH[2]} < major )); then major=$((10#${BASH_REMATCH[2]})); fi
    done
    [[ -n "$major" ]] && printf '%s' "$major"
}

# 1 only for a file of the local instance whose installed version reads as Tomcat 7.
tomcat_is_version7_file() {
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" home="${CATALINA_HOME:-${CATALINA_BASE:-}}" dir info=""
    if [[ "$base" == /* && "$base" != / && "$home" == /* ]] &&
        base="$(tomcat_physical_directory "$base" 2>/dev/null)" &&
        dir="$(tomcat_physical_directory "$(dirname -- "$1")" 2>/dev/null)" && [[ "$dir/" == "$base/"* ]]; then
        info="$(tomcat_installed_info "$home")"
    fi
    if [[ "$info" =~ (Tomcat/|Version\ )7\. ]]; then echo 1; else echo 0; fi
}

# Names of the applications directly under the given deployment directories.
tomcat_app_names() {
    local root entry name names="" unread=0
    for root in "$@"; do
        [[ -d "$root" && -r "$root" && -x "$root" ]] || { unread=1; continue; }
        tomcat_record_entries "$root"
        for entry in "$root"/*; do
            [[ -d "$entry" || ( -f "$entry" && "$entry" == *.war ) ]] || continue
            name="${entry##*/}"; name="${name%.war}"; name="${name//[^[:alnum:]._#-]/?}"
            [[ ", $names, " != *", $name, "* ]] || continue
            names="${names:+$names, }$name"
        done
    done
    (( ! unread )) || names="${names:+$names, }일부 경로 확인 불가"
    printf '%s' "${names:-없음}"
}

# Detailed readers keep counts on line one for the existing verdict logic.
tomcat_append_details() {
    if [[ "$1" == *$'\n'* ]]; then evidence+=$'\n'"${1#*$'\n'}"; fi
}

# May run twice: once before the reference lines, so that the reasons behind the verdict
# come first, and once at the end for the reasons met only while reading the references.
tomcat_append_xml_errors() {
    local reason line
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -s "$CIIP_COMMAND_LOG.xml-error" ]]; then
        while IFS= read -r reason; do
            line="- XML 사전 검사: 확인 불가 ($reason)"
            [[ $'\n'"$evidence"$'\n' == *$'\n'"$line"$'\n'* ]] || evidence+=$'\n'"$line"
        done < "$CIIP_COMMAND_LOG.xml-error"
    fi
}

inspect_tomcat_web_descriptors() (
    local mode="$1" scope="$2" file tmp facts permissions failed=0 checked=0 display
    shift 2
    tmp=$(ciip_web_temp) || return 125
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    for file in "$@"; do
        display="${file//[[:cntrl:]]/?}"
        printf 'SOURCE\t%s\n' "$display" >> "$tmp" || { ciip_web_failure; return 125; }
        if ! facts=$(tomcat_facts "$mode" "$file"); then failed=$((failed+1)); continue; fi
        case "$mode" in
            links|contexts|ldap) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(Server|Context)$'\t'$ ]] || { failed=$((failed+1)); continue; } ;;
            datasources) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(Server|Context|web-app|web-fragment)($|$'\t') ]] || { failed=$((failed+1)); continue; }
                permissions=$(command_value stat -c %a -- "$file" 2>/dev/null || command_value stat -f %Lp "$file" 2>/dev/null) || { failed=$((failed+1)); continue; }
                [[ "$permissions" =~ ^[0-7]{3,4}$ ]] || { failed=$((failed+1)); continue; }
                printf 'PERM\t%d\t%s\n' "$((8#$permissions & 077))" "$permissions" >> "$tmp" || { ciip_web_failure; return 125; } ;;
            *) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(web-app|web-fragment)($|$'\t') ]] || { failed=$((failed+1)); continue; } ;;
        esac
        checked=$((checked+1))
        printf 'FILE\n' >> "$tmp" || { ciip_web_failure; return 125; }
        if [[ "$mode" == links ]]; then
            printf 'V7\t%d\n' "$(tomcat_is_version7_file "$file")" >> "$tmp" || { ciip_web_failure; return 125; }
        fi
        printf '%s\n' "$facts" >> "$tmp" || { ciip_web_failure; return 125; }
    done
    LC_ALL=C TC_MODE="$mode" TC_SCOPE="$scope" TC_CHECKED="$checked" TC_FAILED="$failed" TC_SHOW="${web_evidence_details:-}" awk -F '\t' '
        function detail(text,line) { lines[++n]="- " path (line!="" ? ":" line : "") ": " text }
        function value(s) { return s=="" ? "미지정" : s }
        BEGIN {
            mode=ENVIRON["TC_MODE"]; complete=(ENVIRON["TC_SCOPE"]=="complete")
            checked=ENVIRON["TC_CHECKED"]; partial=ENVIRON["TC_FAILED"]; show=ENVIRON["TC_SHOW"]
            defaults["default"]=1; cgi["cgi"]=1
        }
        show && $1=="SOURCE" {
            if (pending) detail("확인 불가 (XML 형식 또는 권한 조회 실패)")
            path=$2; pending=1; next
        }
        $1=="FILE" { file++; pending=0 }
        show && $1=="ROOT" { detail("서술자 " $2) }
        show && $1=="JDBC" && $2=="true" { detail("DB 리소스, 파일 권한 " perm) }
        show && $1=="LDAPINFO" {
            detail("JNDIRealm digest=" value($2) ", CredentialHandler algorithm=" value($3), $4)
        }
        show && $1=="CONTEXTINFO" { detail("Host=" value($2) ", Context path=" value($3), $4) }
        show && $1=="URL" && $2=="servlet" {
            detail("servlet=" value($3) ", url-pattern=" value($4), $5)
            if (mode=="cgi") candidate[n]=$3
        }
        $1=="LINK" { observed+=$2; partial+=$3 }
        $1=="V7" { seven=$2 }
        $1=="CTX" { if (seven) { observed+=$2; partial+=$3 } else partial+=$4 }
        $1=="OBS" { observed+=$2 }
        $1=="DIGEST" { weak+=$2 }
        $1=="PERM" { access=$2; perm=$3 }
        $1=="JDBC" && $2=="true" && access { observed++ }
        $1=="COMP" && $2=="servlet" {
            if ($3!="" && $4=="org.apache.catalina.servlets.DefaultServlet") defaults[$3]=1
            else if ($3=="default" && $4!="") custom=1
            if ($3!="" && $4=="org.apache.catalina.servlets.CGIServlet") cgi[$3]=1
            if ($3!="" && $4=="org.apache.catalina.servlets.WebdavServlet") webdav[$3]=1
        }
        $1=="COMP" && $4==("org.apache.catalina.ssi." ($2=="servlet"?"SSIServlet":"SSIFilter")) { ssi[file SUBSEP $2 SUBSEP $3]=1 }
        $1=="COMP" { declared[file SUBSEP $2 SUBSEP $3]=1 }
        $1=="MAP" && $3!="" { mapped[$2 SUBSEP $3]=1; mapped_in[file SUBSEP $2 SUBSEP $3]=1; if ($2=="servlet") servlet_maps[$3]=1 }
        $1=="LIST" { settings[$2 SUBSEP tolower($3)]++ }
        END {
            if (mode=="cgi" || mode=="mappings") for (name in servlet_maps) if (mode=="mappings" || name in cgi) observed++
            # A mapping in another file applies only when that file does not declare its own component.
            if (mode=="ssi") for (key in ssi) {
                split(key, bits, SUBSEP); used=(key in mapped_in)
                for (other in mapped_in) {
                    split(other, parts, SUBSEP)
                    if (parts[2]==bits[2] && parts[3]==bits[3] && !(other in declared)) used=1
                }
                if (used) observed++; else partial++
            }
            if (mode=="listings") for (key in settings) {
                split(key, bits, SUBSEP); name=bits[1]
                if (!(name in defaults)) {
                    # WebdavServlet extends DefaultServlet and lists directories the same way.
                    if (name in webdav && bits[2]!="false") {
                        if (bits[2]=="true" && ("servlet" SUBSEP name) in mapped) { observed+=settings[key]; dav++ } else unsure++
                    }
                    continue
                }
                if (bits[2]=="true") observed+=settings[key]; else if (bits[2]=="false") disabled+=settings[key]; else partial++
                if (name=="default" && custom) partial++
            }
            result="MANUAL"
            if (((mode=="links" || mode=="datasources" || mode=="ssi") && observed) || weak) result="VULNERABLE"
            else if (mode=="listings" && complete && (dav || (observed && !disabled && !partial))) result="VULNERABLE"
            else if (complete && checked && !observed && !partial && !unsure) result="GOOD"
            print result, checked, observed+0, partial
            if (show && pending) detail("확인 불가 (XML 형식 또는 권한 조회 실패)")
            for (i=1;i<=n;i++) if (!(i in candidate) || candidate[i] in cgi) print lines[i]
        }
    ' "$tmp"
)

tomcat_descriptor_evidence() {
    local scan="$1" label="$2" unit="$3" verdict files total pending
    read -r verdict files total pending <<< "$scan"
    if [[ -z "$files" || "$files" == 0 ]]; then
        evidence="- 확인한 배포 서술자: 확인 불가 (미지정 또는 판독 실패)
- $label: 확인 불가"
    else
        evidence="- 확인한 배포 서술자: ${files}개
- $label: $total$unit"
    fi
    if [[ -n "$pending" ]]; then evidence+=$'\n'"- 추가 확인: $pending${4:-건}"; fi
    tomcat_append_details "$scan"
}

# TC_ROLES limits the check to the roles one management application accepts.
inspect_tomcat_manager_accounts() {
    local mode=users facts file handler_summary="" arg
    case "${1:-}" in
        --password-inventory) mode=passwords; shift ;;
        --candidate-inventory) mode=user-candidates; shift ;;
        --handler-inventory) mode=handlers; shift ;;
    esac
    for file in "$@"; do
        facts=$(tomcat_facts "$mode" "$file") || return 1
        case "$mode" in
            handlers) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(Server|Context)$'\t'$ ]] || return 1 ;;
            *) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'tomcat-users$'\t' ]] || return 1 ;;
        esac
        handler_summary+="$facts"$'\n'
    done
    LC_ALL=C TC_MODE="$mode" TC_SHOW="${web_evidence_details:-}" awk -F '\t' '
        BEGIN { mode=ENVIRON["TC_MODE"]; show=ENVIRON["TC_SHOW"]; accepted=ENVIRON["TC_ROLES"] }
        function is_manager(roles,    a,k,j) {
            if (accepted!="") {
                k=split(roles,a,",")
                for (j=1;j<=k;j++) {
                    gsub(/^ +| +$/,"",a[j])
                    if (a[j]!="" && index("," accepted ",", "," a[j] ",")) return 1
                }
                return 0
            }
            return ("," roles ",") ~ /,[ ]*(manager|manager-gui|manager-script|manager-jmx|manager-status|admin|admin-gui|admin-script)[ ]*,/
        }
        function manager_roles(s,    a,k,j,out) {
            k=split(s,a,",")
            for (j=1;j<=k;j++) if (is_manager(a[j])) out=out (out ? ", " : "") a[j]
            return out
        }
        $1=="GROUP" { groups[$2]=is_manager($3); group_roles[$2]=$3 }
        $1=="USER" { idx++; roles[idx]=$4; memberships[idx]=$5; names[idx]=$2; default_name[idx]=(mode=="user-candidates" ? $2 ~ /^(admin|tomcat|root)$/ : $2=="true"); absent[idx]=($3!="true") }
        $1=="HANDLER" {
            if ($2!="org.apache.catalina.realm.MessageDigestCredentialHandler") unknown++
            else if ($3 ~ /^SHA-(256|384|512)$/) modern++
            else if ($3 ~ /^(MD5|SHA|SHA-1)$/) legacy++
            else unknown++
        }
        END {
            if (mode=="handlers") { print modern+0, legacy+0, unknown+0; exit }
            for (i=1;i<=idx;i++) {
                manager=is_manager(roles[i]); n=split(memberships[i],items,",")
                effective=roles[i]
                for (j=1;j<=n;j++) {
                    name=items[j]; gsub(/^ +| +$/,"",name)
                    if (groups[name]) { manager=1; effective=effective "," group_roles[name] }
                }
                if (manager) {
                    accounts++; missing+=absent[i]; defaults+=default_name[i]
                    if (show && mode=="passwords")
                        info[accounts]="- 관리 계정 " i ": 이름 " (names[i]=="" ? "확인 불가" : names[i]) ", 역할 " manager_roles(effective) ", 비밀번호 속성 " (absent[i] ? "누락 또는 빈 값" : "있음")
                    if (mode=="user-candidates" && default_name[i])
                        printf "Candidate name=%s roles=%s groups=%s\n", names[i], roles[i], memberships[i]
                }
            }
            if (mode=="users") print defaults+0; else if (mode!="user-candidates") print accounts+0,missing+0
            if (show && mode=="passwords") for (i=1;i<=accounts;i++) print info[i]
        }
    ' <<< "$handler_summary"
}

inspect_web_transfer_limits() {
    web_servlet_transfer_limits tomcat_facts "$@"
}

inspect_web_proxy_routes() {
    shift 2
    local checked=0 observed=0 partial=0 file facts row connectors count result=MANUAL
    local details="" display info
    for file in "$@"; do
        display="${file//[[:cntrl:]]/?}"
        if facts=$(tomcat_facts proxy "$file") && [[ "${facts%%$'\n'*}" == ROOT$'\t'Server$'\t' ]]; then
            row=${facts#*$'\nPROXY\t'}; IFS=$'\t' read -r connectors count <<< "$row"
            if [[ "$connectors" =~ ^[1-9][0-9]*$ && "$count" =~ ^[0-9]+$ ]]; then
                if [[ -n "${web_evidence_details:-}" ]]; then
                    details+=$'\n'"- $display: Connector=$connectors, 프록시 후보=$count"
                    info=$(LC_ALL=C TC_PATH="$display" awk -F '\t' '
                        function val(s) { return s=="" ? "미지정" : s }
                        $1=="PROXYINFO" && NF==6 {
                            print "- " ENVIRON["TC_PATH"] ":" $6 " Service=" val($2) ", Connector port=" val($3) ", proxyName=" val($4) ", proxyPort=" val($5)
                        }' <<< "$facts") || info="- Connector 상세: 확인 불가"
                    if [[ -n "$info" ]]; then details+=$'\n'"$info"; fi
                fi
                checked=$((checked+1)); observed=$((observed+count)); continue
            fi
        fi
        if [[ -n "${web_evidence_details:-}" ]]; then details+=$'\n'"- $display: 확인 불가 (Server 또는 Connector 미확인)"; fi
        partial=$((partial+1))
    done
    if (( checked )) && [[ "${CIIP_TOMCAT_PROXY_REVIEW:-}" == UNAPPROVED ]]; then result=VULNERABLE
    elif (( checked && !partial )) && [[ "${CIIP_TOMCAT_PROXY_REVIEW:-}" == APPROVED ]]; then result=GOOD; fi
    printf '%s %d %d 0 %d%s\n' "$result" "$checked" "$observed" "$partial" "$details"
}

tomcat_context_path() {
    local deployment="$1" reference="$2" value="$3" name dest
    if [[ -z "$value" || "$value" == *'${'* || "$value" == *[[:cntrl:]]* ]]; then echo UNRESOLVED; return; fi
    [[ "$value" == /* ]] || value="$deployment/$value"
    [[ -e "$value" ]] || { echo UNRESOLVED; return; }
    for name in docs examples ROOT; do
        if [[ "$value" -ef "$reference/$name" ]]; then
            if [[ "${external:-}" == content && "$name" != ROOT ]]; then
                echo "DEFAULT_CONTEXT/$name"
            else
                echo DEFAULT_CONTEXT
            fi
            return
        fi
    done
    if [[ -d "$value" ]]; then dest=$(tomcat_physical_directory "$value") || { echo UNRESOLVED; return; }
    else dest=$(tomcat_physical_directory "$(dirname "$value")")/${value##*/}; fi
    [[ -d "$deployment" ]] && deployment=$(tomcat_physical_directory "$deployment") || { echo UNRESOLVED; return; }
    if [[ -L "$value" ]]; then echo UNRESOLVED
    elif [[ "$dest" != "$deployment" && "$dest" != "$deployment/"* ]]; then
        # WEB-11 compares an external docBase with the approved roots.
        if [[ "${external:-}" == external && -d "$dest" ]]; then printf '%s\n' "$dest"; else echo UNRESOLVED; fi
    fi
}

inspect_tomcat_app_bases() {
    local base="$1" reference="$2/webapps.dist" external="${3:-}" facts tag app xml engine host deployment="" dir file nested value
    [[ "$base" == /* && "$base" != / ]] || return 1
    facts=$(tomcat_facts hosts "$base/conf/server.xml") && [[ "$facts" == *$'\nHOST\t'* ]] || return 1
    while IFS=$'\t' read -r tag app xml engine host; do
        case "$tag" in
            HOST)
                app=${app#v}; xml=${xml#v}; engine=${engine#v}; host=${host#v}
                app="${app:-webapps}"
                deployment=""
                if [[ "$app" == *'${'* || "$app" == *[[:cntrl:]]* ]]; then echo UNRESOLVED; continue; fi
                if [[ "$app" == /* ]]; then deployment="$app"; else deployment="$base/$app"; fi
                printf '%s\n' "$deployment"
                if [[ -n "$xml" ]]; then
                    if [[ "$xml" == *'${'* ]]; then echo UNRESOLVED; continue; fi
                    if [[ "$xml" == /* ]]; then dir="$xml"; else dir="$base/$xml"; fi
                    [[ -d "$dir" ]] || { echo UNRESOLVED; continue; }
                elif [[ -n "$engine" && -n "$host" ]]; then dir="$base/conf/$engine/$host"
                else continue; fi
                if [[ -d "${dir%/*}" && ! -x "${dir%/*}" ]]; then echo UNRESOLVED; continue; fi
                if [[ -d "$dir" && ( ! -r "$dir" || ! -x "$dir" ) ]]; then echo UNRESOLVED; continue; fi
                if [[ -d "$dir" ]]; then tomcat_record_entries "$dir"; fi
                for file in "$dir"/*.xml; do
                    [[ -e "$file" || -L "$file" ]] || continue
                    if nested=$(tomcat_facts host-context "$file") && [[ "${nested%%$'\n'*}" == ROOT$'\t'Context$'\t' ]]; then
                        if [[ "$nested" == *$'\nDEPLOY\tv'* ]]; then
                            value=${nested#*$'\nDEPLOY\tv'}; tomcat_context_path "$deployment" "$reference" "$value"
                        fi
                    else echo UNRESOLVED; fi
                done ;;
            DEPLOY) [[ -z "$deployment" ]] || tomcat_context_path "$deployment" "$reference" "${app#v}" ;;
        esac
    done <<< "$facts"
}

tomcat_save_xml_result() {
    local id="$1" title="$2" status="$3" verdict="$4" summary="$5" evidence="$6"
    shift 6
    if [[ "$verdict" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
        evidence+="${evidence:+$'\n'}- xsltproc: 명령 없음"
        local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" file readable=0
        if [[ "$base" == /* && "$base" != / ]]; then
            for file in server.xml context.xml web.xml tomcat-users.xml; do
                if [[ -f "$base/conf/$file" && ! -L "$base/conf/$file" && -r "$base/conf/$file" ]]; then
                    readable=$((readable+1))
                fi
            done
            evidence+="${evidence:+$'\n'}- 읽을 수 있는 기본 XML 파일: 4개 중 ${readable}개"
        fi
        summary+=" XML 판독 도구가 없어 자동 확인을 생략했습니다. 대상 인스턴스의 설정을 확인하고 항목별 근거를 기록하세요."
    fi
    tomcat_append_xml_errors
    if [[ "$id" == WEB-02 ]]; then
        local ref_inventory ref_shape ref_other ref_short ref_tag
        if ciip_reference_begin; then
            if [[ -n "${account_file:-}" && -z "${TC_ROLES:-}" && "${accounts:-}" =~ ^[0-9]+$ && "${missing:-}" =~ ^[0-9]+$ ]] &&
                ref_inventory=$(tomcat_facts storage "$account_file" 2>/dev/null) &&
                [[ "$ref_inventory" == ROOT$'\t'tomcat-users$'\t'*$'\n'STORAGE$'\t'* ]] &&
                IFS=$'\t' read -r ref_tag ref_shape ref_other ref_short <<< "${ref_inventory#*$'\n'}" &&
                [[ "$ref_shape" =~ ^[0-9]+$ && "$ref_other" =~ ^[0-9]+$ && "$ref_short" =~ ^[0-9]+$ ]] &&
                (( ref_shape + ref_other == accounts - missing && ref_short <= ref_other )); then
                evidence+=$'\n'"- 참고 관리 계정 저장값 (빈 값 제외): 해시 모양 ${ref_shape}건, 그 외 ${ref_other}건"
                evidence+=$'\n'"- 참고 8자 미만 저장값 (빈 값 제외): ${ref_short}건 (그 외에서만 집계)"
            else
                evidence+=$'\n- 참고 관리 계정 저장값 (빈 값 제외): 해시 모양·그 외 확인 불가\n- 참고 8자 미만 저장값 (빈 값 제외): 확인 불가'
            fi
            ciip_reference_end
        else
            evidence+=$'\n- 참고 관리 계정 저장값: 확인 불가 (임시 저장 실패)'
        fi
        evidence+=$'\n- 참고 해석: 형식의 모양만 집계하며 평문 또는 해시로 단정하지 않음'
    fi
    save_dual_result "$id" "$title" "$status" "$verdict" "$summary" "$evidence" "$@"
}

# Existence checks only: what else is served that the reviewed evidence does not cover.
tomcat_running_present() {
    local processes
    processes="$(ciip_web_ps Tomcat instance 'org[.]apache[.]catalina[.]startup[.]Bootstrap' 2>/dev/null)" || return 0
    grep -q 'org\.apache\.catalina\.startup\.Bootstrap' <<< "$processes"
}

tomcat_endpoints() {
    local facts
    facts="$(tomcat_facts endpoints "$1/conf/server.xml")" &&
        [[ "$facts" == *$'\nCOUNT\t'* ]] && printf '%s\n' "$facts"
}

# $1: listeners (WEB-16) or apps (WEB-22). 0 when another target exists or cannot be checked.
tomcat_other_targets() {
    local kind="$1" supplied="${2:-1}" base="${CATALINA_BASE:-${CATALINA_HOME:-}}" facts tag connectors hosts entry name apps=" " count=0
    if [[ "$base" != /* ]]; then tomcat_running_present; return; fi
    facts="$(tomcat_endpoints "$base")" || return 0
    while IFS=$'\t' read -r tag connectors hosts; do
        [[ "$tag" == COUNT ]] || continue
        if [[ "$kind" == listeners ]]; then (( (connectors > 1 && connectors > supplied) || (hosts > 1 && hosts > supplied) )); return; fi
        (( hosts <= 1 )) || return 0
    done <<< "$facts"
    [[ -d "$base/webapps" && -r "$base/webapps" && -x "$base/webapps" ]] || return 0
    tomcat_record_entries "$base/webapps"
    for entry in "$base"/webapps/*; do
        [[ -d "$entry" || "$entry" == *.war ]] || continue
        name="${entry##*/}"; name="${name%.war}"
        [[ "$apps" == *" $name "* ]] || { apps+="$name "; count=$((count+1)); }
    done
    (( count > 1 ))
}

# Names of every deployed application, one per line. Fails when the list may be
# incomplete: several hosts, contexts declared in server.xml, or unreadable paths.
# Context descriptor file names are application names too.
tomcat_deployed_apps() (
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" facts tag app xml engine host root="" directory entry name
    local -a described=()
    [[ "$base" == /* && "$base" != / ]] || return 1
    facts="$(tomcat_facts hosts "$base/conf/server.xml")" || return 1
    while IFS=$'\t' read -r tag app xml engine host; do
        case "$tag" in
            ROOT) continue ;;
            HOST) ;;
            *) return 1 ;;
        esac
        app=${app#v}; xml=${xml#v}; engine=${engine#v}; host=${host#v}
        [[ -z "$root" && -z "$xml" && "$engine" =~ ^[[:alnum:]_-]+$ &&
           "$host" =~ ^[[:alnum:]_-][[:alnum:]._-]*$ ]] || return 1
        app=${app:-webapps}
        [[ "$app" != *'$'* ]] || return 1
        [[ "$app" == /* ]] && root="$app" || root="$base/$app"
        directory="$base/conf/$engine"
        [[ ! -d "$directory" || -x "$directory" ]] || return 1
        directory+="/$host"
        if [[ -e "$directory" || -L "$directory" ]]; then
            [[ -d "$directory" && -r "$directory" && -x "$directory" ]] || return 1
            tomcat_record_entries "$directory"
            for entry in "$directory"/*.xml "$directory"/.*.xml; do
                [[ -e "$entry" || -L "$entry" ]] || continue
                name="${entry##*/}"; name="${name%.xml}"
                [[ -f "$entry" && -n "$name" && "$name" != *[[:cntrl:]]* ]] || return 1
                described+=("$name")
            done
        fi
    done <<< "$facts"
    [[ -n "$root" && -d "$root" && -r "$root" && -x "$root" ]] || return 1
    shopt -s nullglob dotglob
    {
        tomcat_record_entries "$root"
        for entry in "$root"/*; do
            [[ -d "$entry" || "$entry" == *.war ]] || continue
            name="${entry##*/}"; name="${name%.war}"
            [[ "$name" != *[[:cntrl:]]* ]] || exit 1
            printf '%s\n' "$name"
        done
        for name in ${described[@]+"${described[@]}"}; do printf '%s\n' "$name"; done
    } | LC_ALL=C sort -u
)

web_main_config_missing() {
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" name path found
    if [[ "$base" != /* ]]; then tomcat_running_present; return; fi
    for name in server.xml web.xml context.xml tomcat-users.xml; do
        [[ -e "$base/conf/$name" ]] || continue
        found=0
        for path in "$@"; do [[ "$path" -ef "$base/conf/$name" ]] && found=1; done
        (( found )) || return 0
    done
    return 1
}

# JULI file handler directories, in the same form as the access log facts.
tomcat_juli_directories() {
    local file="$1/conf/logging.properties"
    if [[ ! -e "$file" ]]; then
        [[ ! -d "$1/logs" ]] || printf 'LOGDIR\tvlogs\n'
        return
    fi
    [[ -f "$file" && -r "$file" ]] || return 1
    command_exec awk '
        { line=pending $0; pending="" }
        line ~ /^[[:space:]]*[#!]/ { next }
        line ~ /\\$/ { pending=substr(line,1,length(line)-1); next }
        {
            sub(/^[[:space:]]+/,"",line)
            if (!match(line,/[[:space:]]*[=:][[:space:]]*/)) next
            key=substr(line,1,RSTART-1); value=substr(line,RSTART+RLENGTH); sub(/[[:space:]]+$/,"",value)
            if (key ~ /FileHandler\.directory$/) { sub(/\.directory$/,"",key); located[key]=1; print "LOGDIR\tv" value }
            else if (key=="handlers" || key ~ /\.handlers$/) {
                n=split(value,list,/[[:space:],]+/)
                for (i=1;i<=n;i++) if (list[i] ~ /FileHandler$/) used[list[i]]=1
            }
        }
        END { for (name in used) if (!(name in located)) print "LOGDIR\tvlogs" }' "$file"
}

web_log_other_targets() {
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" facts tag value parent known
    declare -F web_log_directory >/dev/null || source "$SCRIPT_DIR/lib/web_log_permissions.sh" || return 0
    if [[ "$base" != /* ]]; then tomcat_running_present; return; fi
    facts="$(tomcat_endpoints "$base")" || return 0
    facts+=$'\n'"$(tomcat_juli_directories "$base")" || return 0
    while IFS=$'\t' read -r tag value; do
        [[ "$tag" == LOGDIR ]] || continue
        value="${value#v}"; value="${value:-logs}"
        value="${value/'${catalina.base}'/$base}"
        [[ "$value" != *'$'* ]] || return 0
        [[ "$value" == /* ]] || value="$base/$value"
        value="$(web_log_directory "$value")" || return 0
        known=0
        for parent in "$@"; do
            parent="$(web_log_directory "$parent")" || continue
            [[ "$value" == "$parent" || "$value" == "$parent/"* ]] && known=1
        done
        (( known )) || return 0
    done <<< "$facts"
    return 1
}

tc_file_note() {
    local label="$1" mode="$2" file="$3" rows display line
    ciip_display_name display "$file"
    if [[ -z "$file" ]] || ! rows=$(tomcat_facts "$mode" "$file"); then
        rows="확인 불가"
    elif [[ "$rows" == *$'\n'* ]]; then
        rows=${rows#*$'\n'}
    else
        rows="없음"
    fi
    if [[ "$rows" == *$'\n'* ]]; then
        line=$(awk 'END {print NR}' <<< "$rows")
        if (( line > 20 )); then
            printf '\n- 참고 %s [%s]: 총 %d행 (앞 20행만 표시, 나머지 생략)' "$label" "${display:-경로 미확인}" "$line"
            rows=$(awk 'NR<=20' <<< "$rows")
        fi
    fi
    while IFS= read -r line; do
        printf '\n- 참고 %s [%s]: %s' "$label" "${display:-경로 미확인}" "$line"
    done <<< "$rows"
}

tc_config_notes() (
    source "$SCRIPT_DIR/lib/running_scope.sh" || exit
    local -a tc_note_uids=()
    tc_select_base
    if [[ -z "$tc_base" && -n "${tc_running_bases[1]:-}" ]]; then
        local ref_base ref_uid ref_i owner
        for ((ref_i=0; ref_i<${#tc_running_bases[@]}; ref_i++)); do
            ref_base=${tc_running_bases[ref_i]%/}
            ref_uid=${tc_note_uids[ref_i]:-}
            [[ "$ref_uid" =~ ^[0-9]+$ && "$ref_base" == /* && "$ref_base" != *[[:cntrl:]]* &&
               -d "$ref_base" && ! "$ref_base" -ef / ]] || continue
            tc_owned_path "$ref_uid" "$ref_base" || continue
            if [[ "$1" == upload ]]; then
                tc_file_note "UID $ref_uid 업로드 경로" upload-note "$ref_base/conf/context.xml"
            else
                if [[ "$1" == defaults ]]; then
                    tc_file_note "UID $ref_uid multipart-config" multipart-note "$ref_base/conf/web.xml"
                fi
                tc_file_note "UID $ref_uid maxPostSize" post-note "$ref_base/conf/server.xml"
            fi
        done
    fi
    if [[ "$1" == upload ]]; then
        tc_file_note '업로드 경로' upload-note "${tc_base:+$tc_base/conf/context.xml}"
    else
        if [[ "$1" == defaults ]]; then
            tc_file_note multipart-config multipart-note "${tc_base:+$tc_base/conf/web.xml}"
        fi
        tc_file_note maxPostSize post-note "${tc_base:+$tc_base/conf/server.xml}"
    fi
)

tc_context_notes() {
    local descriptor
    for descriptor in "$@"; do
        [[ "${descriptor##*/}" == server.xml ]] || continue
        tc_file_note Context base-note "$descriptor"
    done
}
