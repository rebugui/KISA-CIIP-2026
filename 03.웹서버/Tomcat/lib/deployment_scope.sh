#!/bin/bash
tc_link_paths=""
# Match supplied XML files to a static Tomcat deployment. Packed applications,
# external contexts and generated registrations require independent review.
tomcat_standard_context() {
    local file="$1" status=0
    [[ -f "$file" && -r "$file" && ! -L "$file" ]] || return 1
    # A reference even inside a comment leaves this static inventory conservative.
    command_value LC_ALL=C grep -Eiq 'altDDName|docBase|legacyAppBase|PreResources|JarResources|PostResources|VirtualWebappLoader|externalRepositories|<!DOCTYPE|<!ENTITY' "$file" || status=$?
    [[ "$status" == 1 ]]
}

# "web" covers the settings in web.xml. "restricted" is the web scope for CGI: Tomcat runs
# that class only in privileged contexts, so libraries of other applications cannot enable it.
tomcat_scope_matches() (
    local mode="$1" restricted=0 libraries=0 base="${CATALINA_BASE:-${CATALINA_HOME:-}}" facts tag app xml engine host
    local directory entry file deployed path actual managed=0 unseen=0
    shift
    [[ "$base" == /* && "$base" != / && $# -gt 0 ]] || return 1
    base=$(tomcat_physical_directory "$base") || return 1
    local -a expected=() contexts=()
    if [[ "$mode" == restricted ]]; then mode=web restricted=1; fi
    shopt -s nullglob dotglob
    case "$mode" in
        web) expected=("$base/conf/web.xml") ;;
        context) expected=("$base/conf/server.xml" "$base/conf/context.xml") ;;
        *) return 1 ;;
    esac
    tomcat_standard_context "$base/conf/server.xml" && tomcat_standard_context "$base/conf/context.xml" || return 1
    tomcat_facts host-context "$base/conf/context.xml" >/dev/null || return 1
    contexts=("$base/conf/server.xml" "$base/conf/context.xml")
    facts=$(tomcat_facts hosts "$base/conf/server.xml") || return 1
    while IFS=$'\t' read -r tag app xml engine host; do
        case "$tag" in
            ROOT) continue ;;
            HOST) ;;
            *) return 1 ;;
        esac
        app=${app#v}; xml=${xml#v}; engine=${engine#v}; host=${host#v}
        [[ "$engine" =~ ^[[:alnum:]_-]+$ && "$host" =~ ^[[:alnum:]._-]+$ &&
            "$host" != . && "$host" != .. && -z "$xml" ]] || return 1
        app=${app:-webapps}
        [[ "$app" != *'$'* && "$app" != *[[:cntrl:]]* ]] || return 1
        deployed=$app
        [[ "$app" == /* ]] || deployed="$base/$app"
        if [[ -L "$deployed" ]]; then
            deployed=$(tomcat_physical_directory "$deployed") || return 1
            [[ -n "$deployed" && $'\n'"${tc_link_paths:-}"$'\n' == *$'\n'"$app"$'\t'"$deployed"$'\n'* ]] || return 1
        elif [[ "$app" == /* ]]; then return 1; fi
        [[ "$(tomcat_physical_directory "$deployed")" == "$deployed" && -r "$deployed" && -x "$deployed" ]] || return 1
        directory="$base/conf/$engine/$host"
        # An unsearchable parent hides Context files from the -e test below.
        if [[ -d "$base/conf/$engine" && ! -x "$base/conf/$engine" ]]; then unseen=1; fi
        if [[ -e "$directory" || -L "$directory" ]]; then
            [[ "$(tomcat_physical_directory "$directory")" == "$directory" && -r "$directory" && -x "$directory" ]] || return 1
            tomcat_record_entries "$directory"
            for entry in "$directory"/*.xml; do
                # An external context may deploy an app outside the observed appBase.
                return 1
            done
            if [[ -e "$directory/context.xml.default" ]]; then
                tomcat_standard_context "$directory/context.xml.default" || return 1
                contexts+=("$directory/context.xml.default")
            fi
            if [[ -e "$directory/$mode.xml.default" ]]; then expected+=("$directory/$mode.xml.default"); fi
        fi
        tomcat_record_entries "$deployed"
        for entry in "$deployed"/*; do
            [[ -d "$entry" && ! -L "$entry" && -r "$entry" && -x "$entry" ]] || return 1
            for directory in "$entry/META-INF" "$entry/WEB-INF" "$entry/WEB-INF/lib" "$entry/WEB-INF/classes"; do
                if [[ -e "$directory" || -L "$directory" ]]; then
                    [[ -d "$directory" && ! -L "$directory" && -r "$directory" && -x "$directory" ]] || return 1
                fi
            done
            path="$entry/META-INF/context.xml"
            if [[ -e "$path" || -L "$path" ]]; then
                tomcat_standard_context "$path" || return 1
                actual=$(tomcat_facts host-context "$path") || return 1
                [[ "$actual" != *$'\nDEPLOY'* ]] || return 1
                contexts+=("$path")
                if [[ "$mode" == context ]]; then expected+=("$path"); fi
            fi
            if [[ "$mode" == web ]]; then
                path="$entry/WEB-INF/web.xml"
                if (( restricted )) || [[ -e "$path" || -L "$path" ]]; then expected+=("$path"); fi
                if [[ -e "$entry/WEB-INF/tomcat-web.xml" ]]; then expected+=("$entry/WEB-INF/tomcat-web.xml"); fi
                for file in "$entry"/WEB-INF/lib/* "$entry"/WEB-INF/classes/*; do
                    libraries=$restricted; break
                done
            fi
        done
        managed=1
    done <<< "$facts"
    (( managed )) || return 1
    if (( libraries )); then tomcat_unprivileged "${contexts[@]}" || return 1; fi
    for file in "$@" "${expected[@]}"; do
        [[ "$file" == /* && -f "$file" && -r "$file" && ! -L "$file" && "$file" != *[[:cntrl:]]* &&
            "$(tomcat_physical_directory "${file%/*}")" == "${file%/*}" ]] || return 1
    done
    cmp -s <(printf '%s\n' "$@" | LC_ALL=C sort -u) <(printf '%s\n' "${expected[@]}" | LC_ALL=C sort -u) || return 1
    # 2: the supplied files match, but the Context directory could not be seen.
    (( ! unseen )) || return 2
)
