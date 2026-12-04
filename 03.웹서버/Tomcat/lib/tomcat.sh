#!/bin/bash
# Read narrowly scoped facts from local Tomcat XML with the system XML tools.
# Descriptors containing DTDs and unsupported encodings require manual review.
tomcat_facts() (
    local mode="$1" file="$2" tmp
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || exit 1
    command -v xsltproc >/dev/null 2>&1 || exit 1
    tmp=$(mktemp) || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    head -c 8388609 < "$file" > "$tmp" && (( $(wc -c < "$tmp") <= 8388608 )) || exit 1
    LC_ALL=C tr -d '\000' < "$tmp" | cmp -s - "$tmp" || exit 1
    if LC_ALL=C grep -Eiq '<!DOCTYPE|<!ENTITY' "$tmp"; then exit 1; fi
    # Check the entire declaration even if encoding is written on another line.
    LC_ALL=C awk '
        NR==1 { sub(/^\357\273\277/,"") }
        !started {
            sub(/^[[:space:]]*/, "")
            if (!$0) next
            if (substr($0,1,1)!="<") exit 1
            if ($0 !~ /^<\?xml([[:space:]]|$)/) exit 0
            started=1
        }
        { decl=decl " " tolower($0) }
        length(decl)>16384 { exit 1 }
        /\?>/ {
            sub(/\?>.*/, "", decl)
            if (decl ~ /encoding[[:space:]]*=/ &&
                decl !~ /encoding[[:space:]]*=[[:space:]]*"(utf-8|us-ascii)"/ &&
                decl !~ ("encoding[[:space:]]*=[[:space:]]*" sprintf("%c",39) "(utf-8|us-ascii)" sprintf("%c",39))) exit 1
            exit 0
        }
    ' "$tmp" || exit 1
    xsltproc --nonet --novalid --nowrite --nomkdir --stringparam mode "$mode" \
        "$SCRIPT_DIR/lib/tomcat_facts.xsl" "$tmp" 2>/dev/null
)

inspect_tomcat_web_descriptors() (
    local mode="$1" scope="$2" file tmp facts permissions failed=0 checked=0
    shift 2
    tmp=$(mktemp) || return 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    for file in "$@"; do
        if ! facts=$(tomcat_facts "$mode" "$file"); then failed=$((failed+1)); continue; fi
        case "$mode" in
            links|contexts|ldap) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(Server|Context)$'\t'$ ]] || { failed=$((failed+1)); continue; } ;;
            datasources) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(Server|Context|web-app|web-fragment)($|$'\t') ]] || { failed=$((failed+1)); continue; }
                permissions=$(stat -c %a -- "$file" 2>/dev/null || stat -f %Lp "$file" 2>/dev/null) || { failed=$((failed+1)); continue; }
                [[ "$permissions" =~ ^[0-7]{3,4}$ ]] || { failed=$((failed+1)); continue; }
                printf 'PERM\t%d\n' "$((8#$permissions & 077))" >> "$tmp" ;;
            *) [[ "${facts%%$'\n'*}" =~ ^ROOT$'\t'(web-app|web-fragment)($|$'\t') ]] || { failed=$((failed+1)); continue; } ;;
        esac
        checked=$((checked+1))
        printf '%s\n' "$facts" >> "$tmp"
    done
    LC_ALL=C awk -F '\t' -v mode="$mode" -v complete="$scope" -v checked="$checked" -v partial="$failed" '
        BEGIN { defaults["default"]=1; cgi["cgi"]=1; complete=(complete=="complete") }
        $1=="LINK" { observed+=$2; partial+=$3 }
        $1=="OBS" { observed+=$2 }
        $1=="PERM" { access=$2 }
        $1=="JDBC" && $2=="true" && access { observed++ }
        $1=="COMP" && $2=="servlet" {
            if ($3!="" && $4=="org.apache.catalina.servlets.DefaultServlet") defaults[$3]=1
            else if ($3=="default" && $4!="") custom=1
            if ($3!="" && $4=="org.apache.catalina.servlets.CGIServlet") cgi[$3]=1
        }
        $1=="COMP" && $4==("org.apache.catalina.ssi." ($2=="servlet"?"SSIServlet":"SSIFilter")) { ssi[$2 SUBSEP $3]=1 }
        $1=="MAP" && $3!="" { mapped[$2 SUBSEP $3]=1; if ($2=="servlet") servlet_maps[$3]=1 }
        $1=="LIST" { settings[$2 SUBSEP tolower($3)]++ }
        END {
            if (mode=="cgi" || mode=="mappings") for (name in servlet_maps) if (mode=="mappings" || name in cgi) observed++
            if (mode=="ssi") for (name in ssi) { if (name in mapped) observed++; else partial++ }
            if (mode=="listings") for (key in settings) {
                split(key, bits, SUBSEP); name=bits[1]
                if (!(name in defaults)) continue
                if (bits[2]=="true") observed+=settings[key]; else if (bits[2]=="false") disabled+=settings[key]; else partial++
                if (name=="default" && custom) partial++
            }
            result="MANUAL"
            if ((mode=="links" || mode=="datasources" || mode=="ssi") && observed) result="VULNERABLE"
            else if (mode=="listings" && complete && observed && !disabled && !partial) result="VULNERABLE"
            else if (complete && checked && !observed && !partial) result="GOOD"
            print result, checked, observed+0, partial
        }
    ' "$tmp"
)

inspect_tomcat_manager_accounts() {
    local mode=users facts file handler_summary="" arg
    case "${1:-}" in
        --password-inventory) mode=passwords; shift ;;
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
    LC_ALL=C awk -F '\t' -v mode="$mode" '
        function is_manager(roles) { return ("," roles ",") ~ /,[ ]*(manager|manager-gui|manager-script|manager-jmx|manager-status|admin|admin-gui|admin-script)[ ]*,/ }
        $1=="GROUP" { groups[$2]=is_manager($3) }
        $1=="USER" { idx++; roles[idx]=$4; memberships[idx]=$5; default_name[idx]=($2=="true"); absent[idx]=($3!="true") }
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
                for (j=1;j<=n;j++) { name=items[j]; gsub(/^ +| +$/,"",name); if (groups[name]) manager=1 }
                if (manager) { accounts++; missing+=absent[i]; defaults+=default_name[i] }
            }
            if (mode=="users") print defaults+0; else print accounts+0,missing+0
        }
    ' <<< "$handler_summary"
}

inspect_web_transfer_limits() {
    local download="$2" file facts result
    shift 2
    local all="" unknown=0
    for file in "$@"; do
        if facts=$(tomcat_facts limits "$file") &&
           [[ "${facts%%$'\n'*}" == ROOT$'\t'web-app$'\t'* && "$facts" == *$'\nLIMIT\t'* ]]; then
            all+="$facts"$'\n'
        else unknown=$((unknown+1)); fi
    done
    LC_ALL=C awk -F '\t' -v partial="$unknown" -v download="$download" '
        $1=="LIMIT" {
            file=($2 ? $3 : "-1"); request=($4 ? $5 : "-1")
            if ($2>1 || $4>1 || file !~ /^-?[0-9]+$/ || request !~ /^-?[0-9]+$/ || length(file)>19 || length(request)>19) partial++
            else if (file+0>0) limited++
            else if (request+0>0 || file+0==0 || request+0==0) partial++
            else unlimited++
        }
        END {
            result="MANUAL"
            if (unlimited || download=="UNLIMITED") result="VULNERABLE"
            else if (limited && !partial && (download=="LIMITED" || download=="DISABLED")) result="GOOD"
            print result,limited+0,unlimited+0,partial+0
        }
    ' <<< "$all"
}

inspect_web_proxy_routes() {
    shift 2
    local checked=0 observed=0 partial=0 file facts row connectors count result=MANUAL
    for file in "$@"; do
        if facts=$(tomcat_facts proxy "$file") && [[ "${facts%%$'\n'*}" == ROOT$'\t'Server$'\t' ]]; then
            row=${facts#*$'\n'}; IFS=$'\t' read -r _ connectors count <<< "$row"
            if [[ "$connectors" =~ ^[1-9][0-9]*$ && "$count" =~ ^[0-9]+$ ]]; then
                checked=$((checked+1)); observed=$((observed+count)); continue
            fi
        fi
        partial=$((partial+1))
    done
    if (( checked )) && [[ "${CIIP_TOMCAT_PROXY_REVIEW:-}" == UNAPPROVED ]]; then result=VULNERABLE
    elif (( checked && !partial )) && [[ "${CIIP_TOMCAT_PROXY_REVIEW:-}" == APPROVED ]]; then result=GOOD; fi
    printf '%s %d %d 0 %d\n' "$result" "$checked" "$observed" "$partial"
}

tomcat_context_path() {
    local deployment="$1" reference="$2" value="$3" name dest
    if [[ -z "$value" || "$value" == *'${'* || "$value" == *[[:cntrl:]]* ]]; then echo UNRESOLVED; return; fi
    [[ "$value" == /* ]] || value="$deployment/$value"
    [[ -e "$value" ]] || { echo UNRESOLVED; return; }
    for name in docs examples ROOT; do
        if [[ "$value" -ef "$reference/$name" ]]; then echo DEFAULT_CONTEXT; return; fi
    done
    if [[ -d "$value" ]]; then dest=$(cd -P -- "$value" && pwd) || { echo UNRESOLVED; return; }
    else dest=$(cd -P -- "$(dirname "$value")" && pwd)/${value##*/}; fi
    [[ -d "$deployment" ]] && deployment=$(cd -P -- "$deployment" && pwd) || { echo UNRESOLVED; return; }
    if [[ -L "$value" || ( "$dest" != "$deployment" && "$dest" != "$deployment/"* ) ]]; then echo UNRESOLVED; fi
}

inspect_tomcat_app_bases() {
    local base="$1" reference="$2/webapps.dist" facts tag app xml engine host deployment="" dir file nested value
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
                if [[ -d "$dir" && ( ! -r "$dir" || ! -x "$dir" ) ]]; then echo UNRESOLVED; continue; fi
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
        local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" file readable=0
        if [[ "$base" == /* && "$base" != / ]]; then
            for file in server.xml context.xml web.xml tomcat-users.xml; do
                if [[ -f "$base/conf/$file" && ! -L "$base/conf/$file" && -r "$base/conf/$file" ]]; then
                    readable=$((readable+1))
                fi
            done
            evidence+=" Tomcat conf 기본 XML 4개 중 읽을 수 있는 파일 ${readable}개."
        fi
        summary+=" XML 판독 도구가 없어 자동 확인을 생략했습니다. 대상 인스턴스의 설정을 확인하고 비밀번호를 제외한 항목별 근거를 기록하세요."
    fi
    save_dual_result "$id" "$title" "$status" "$verdict" "$summary" "$evidence" "$@"
}
