#!/bin/bash
# Apache 설정 및 모듈 조회.

declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

declare -F command_value >/dev/null || command_value() { command_exec "$@"; }

apache_main_document_root() {
    source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1
    local -a web_source=("$@")
    ciip_web_filter awk '/^Main DocumentRoot: / {print}'
}

apache_inspection_executable() {
    local command
    # Debian's wrapper loads its environment. RPM-based apachectl may only manage the service.
    for command in apache2ctl httpd apachectl; do
        command -v "$command" && return 0
    done
    return 1
}

count_apache_directives() {
    local files="$1" directive="$2" line path count total=0 found=0
    local entry='^[[:blank:]]+\(([0-9]+|\*)\)[[:blank:]]+(/[^[:cntrl:]]+)$'
    [[ "${files%%$'\n'*}" == "Included configuration files:" ]] || return 1
    while IFS= read -r line; do
        [[ "$line" == "Included configuration files:" ]] && continue
        [[ "$line" =~ $entry ]] || return 1
        path="${BASH_REMATCH[2]}"
        [[ -f "$path" && -r "$path" ]] || return 1
        # Apache joins a line ending in a single backslash with the next one.
        count="$(command_value awk -v directive="$directive" '
                     { line=pending $0; pending="" }
                     line ~ /(^|[^\\])\\$/ { pending=substr(line,1,length(line)-1); next }
                     tolower(line) ~ directive {n++}
                     END { if (pending != "" && tolower(pending) ~ directive) n++; print n+0 }' "$path")" || return 1
        total=$((total + count))
        found=1
    done <<< "$files"
    (( found )) || return 1
    printf '%s\n' "$total"
}

scan_apache_directives() {
    local directive="$1" config="${CIIP_APACHE_CONFIG:-}" executable files
    local -a options=(-t -D DUMP_INCLUDES)
    if [[ -n "$config" ]]; then
        [[ "$config" == /* && -f "$config" && -r "$config" ]] && options+=(-f "$config") || options=()
    fi
    if (( ${#options[@]} )); then
        executable="$(apache_inspection_executable)" &&
            files="$(command_exec LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" || return 1
        count_apache_directives "$files" "$directive"
    else
        return 1
    fi
}

# Existence checks only: what else is served that the inspected configuration does not cover.
apache_process_args() {
    source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1
    local pattern='^([^[:blank:]]*/)?(httpd|apache2)([.](prefork|worker|event))?([[:blank:]:]|$)'
    ciip_web_ps Apache instance "$pattern" 2>/dev/null && return 0
    local entry line found=1
    for entry in /proc/[0-9]*/cmdline; do
        [[ -r "$entry" ]] || continue
        line="$(ciip_web_cmdline "$entry" Apache instance "$pattern")" || continue
        found=0
        [[ -z "$line" ]] || printf '%s\n' "$line"
    done
    return "$found"
}

apache_server_present() {
    local processes
    processes="$(apache_process_args)" || return 0
    grep -Eq '^([^[:blank:]]*/)?(httpd|apache2)(\.(prefork|worker|event))?([[:blank:]:]|$)' <<< "$processes"
}

apache_config_files() {
    local executable config="${CIIP_APACHE_CONFIG:-}" files line
    local -a options=(-t -D DUMP_INCLUDES)
    local entry='^[[:blank:]]+\(([0-9]+|\*)\)[[:blank:]]+(/[^[:cntrl:]]+)$'
    [[ -z "$config" ]] || options+=(-f "$config")
    executable="$(apache_inspection_executable)" || return 1
    files="$(command_exec LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" || return 1
    [[ "${files%%$'\n'*}" == "Included configuration files:" ]] || return 1
    while IFS= read -r line; do
        [[ "$line" =~ $entry ]] || continue
        [[ -r "${BASH_REMATCH[2]}" ]] || return 1
        printf '%s\n' "${BASH_REMATCH[2]}"
    done <<< "$files"
}

# 0 when the configuration cannot be listed although a server is here.
apache_config_unknown() {
    apache_inspection_executable >/dev/null 2>&1 || apache_server_present
}

# 0 when a running instance uses another binary or configuration, or ps fails.
apache_other_instance() {
    [[ -z "${CIIP_APACHE_CONFIG:-}" ]] || return 1
    local processes executable standard="" main="" name value i
    local -a argv
    processes="$(apache_process_args)" || return 0
    while read -r -a argv; do
        (( ${#argv[@]} )) || continue
        name="${argv[0]##*/}"; name="${name%:}"
        [[ "$name" =~ ^(httpd|apache2)(\.(prefork|worker|event))?$ ]] || continue
        if [[ "${argv[0]}" == /* ]]; then
            if [[ -z "$standard" ]]; then
                executable="$(apache_inspection_executable)" || return 0
                case "${executable##*/}" in
                    apache2ctl) standard="${executable%/*}/apache2" ;;
                    *) standard="${executable%/*}/httpd" ;;
                esac
            fi
            [[ "${argv[0]}" -ef "$standard" ]] || return 0
        fi
        for (( i=1; i<${#argv[@]}; i++ )); do
            case "${argv[i]}" in
                -d*) return 0 ;;
                -f*)
                    value="${argv[i]#-f}"
                    [[ -n "$value" ]] || value="${argv[i+1]:-}"
                    if [[ -z "$main" ]]; then
                        main="$(apache_config_files)" || return 0
                        main="${main%%$'\n'*}"
                    fi
                    [[ "$value" -ef "$main" ]] || return 0 ;;
            esac
        done
    done <<< "$processes"
    return 1
}

# 0 when more than one named host is configured ("plain": HTTP hosts only), or unknown.
apache_other_hosts() {
    local plain="${1:-}" supplied="${2:-1}" files file count
    local -a list=()
    if ! files="$(apache_config_files)"; then apache_config_unknown; return; fi
    while IFS= read -r file; do [[ -z "$file" ]] || list+=("$file"); done <<< "$files"
    (( ${#list[@]} )) || return 0
    count="$(command_exec awk -v plain="$plain" '
        { line=tolower($0); sub(/^[[:blank:]]+/,"",line); split(line,word,/[[:blank:]]+/) }
        line ~ /^<virtualhost/ { inside=1; tls=(line ~ /:443([[:blank:]>]|$)/); name=""; next }
        line ~ /^<\/virtualhost/ {
            if (!(plain!="" && tls)) {
                if (name=="" || name=="_default_") name="_default_" (plain!="" ? ++unnamed : "")
                names[name]=1
            }
            inside=0; next
        }
        inside && word[1]=="sslengine" && word[2]=="on" { tls=1 }
        inside && word[1]=="servername" { name=word[2]; gsub(/"/,"",name); sub(/^[a-z]+:\/\//,"",name); sub(/:[0-9]+$/,"",name) }
        END { for (n in names) c++; print c+0 }' "${list[@]}")" || return 0
    (( count > 1 && count > supplied ))
}

# 0 when a loaded configuration file is not among the reviewed paths, or unknown.
web_main_config_missing() {
    local files file path found seen=0
    if ! files="$(apache_config_files)"; then apache_config_unknown; return; fi
    while IFS= read -r file; do
        [[ -n "$file" ]] || continue
        seen=1 found=0
        for path in "$@"; do [[ "$path" -ef "$file" ]] && found=1; done
        (( found )) || return 0
    done <<< "$files"
    (( ! seen ))
}

# 0 when a configured file log is outside the reviewed directories, or unknown.
web_log_other_targets() {
    local files file value root="" executable="" directory main parent known
    declare -F web_log_directory >/dev/null || source "$SCRIPT_DIR/lib/web_log_permissions.sh" || return 0
    local -a list=()
    if ! files="$(apache_config_files)"; then apache_config_unknown; return; fi
    main="${files%%$'\n'*}"
    while IFS= read -r file; do [[ -z "$file" ]] || list+=("$file"); done <<< "$files"
    (( ${#list[@]} )) || return 0
    executable="$(apache_inspection_executable)" || return 0
    root="$(command_exec awk 'tolower($1)=="serverroot" { v=$2; gsub(/"/,"",v) } END { print v }' "${list[@]}")" || return 0
    [[ -n "$root" ]] || root="${main%/*}"
    while IFS= read -r value; do
        value="${value#\"}"; value="${value%%\"*}"
        # A piped log's storage cannot be read from the configuration.
        [[ "$value" != '|'* ]] || return 0
        case "$value" in ''|syslog*|/dev/*) continue ;; esac
        if [[ "${executable##*/}" == apache2ctl ]]; then
            value="${value/'${APACHE_LOG_DIR}'/\/var\/log\/apache2}"
        fi
        [[ "$value" != *'$'* ]] || return 0
        [[ "$value" == /* ]] || value="$root/$value"
        directory="$(web_log_directory "${value%/*}")" || return 0
        known=0
        for parent in "$@"; do
            parent="$(web_log_directory "$parent")" || continue
            [[ "$directory" == "$parent" || "$directory" == "$parent/"* ]] && known=1
        done
        (( known )) || return 0
    done < <(command_exec awk '{ d=tolower($1) } d=="customlog" || d=="errorlog" || d=="transferlog" {
        line=$0; sub(/^[[:blank:]]*[^[:blank:]]+[[:blank:]]+/,"",line)
        if (line ~ /^"?[|]/) { print "|"; next }
        if (line !~ /^"/) sub(/[[:blank:]].*/,"",line)
        print line }' "${list[@]}")
    return 1
}

# 0 when per-directory proxy rules exist, or their tree cannot be inspected safely.
# Detection is a review request: AllowOverride and business need remain separate.
apache_htaccess_proxy() (
    local pattern="$1" files file root snapshot bytes count=0 started=$SECONDS result
    local -a list=()
    if ! files="$(apache_config_files)"; then apache_config_unknown; return; fi
    while IFS= read -r file; do [[ -z "$file" ]] || list+=("$file"); done <<< "$files"
    (( ${#list[@]} )) || return 0
    source "$SCRIPT_DIR/lib/bounded_check.sh" || return 0
    source "$SCRIPT_DIR/lib/web_service_state.sh" || return 0
    snapshot=$(ciip_web_temp) || return 0
    trap 'rm -f -- "$snapshot"' EXIT
    while IFS= read -r root; do
        if [[ "$root" == \"* ]]; then
            root="${root#\"}"; root="${root%%\"*}"
        else
            root="${root%%[[:blank:]]*}"
        fi
        [[ "$root" == /* && ! -L "$root" && -d "$root" && -r "$root" && -x "$root" ]] || return 0
        # Never follow links outside the selected tree. A link or failed traversal needs review.
        command_exec ciip_bounded_check 5 find "$root" \( -type l -o -name .htaccess \) -print0 > "$snapshot" 2>/dev/null || return 0
        bytes=$(wc -c < "$snapshot") || return 0
        (( bytes <= 1048576 )) || return 0
        while IFS= read -r -d '' file; do
            count=$((count+1))
            (( count <= 256 && SECONDS - started <= 10 )) || return 0
            [[ ! -L "$file" && -f "$file" && -r "$file" ]] || return 0
            local rc=0 size_out
            if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
                size_out=$(ciip_web_temp) || return 0
                wc -c < "$file" > "$size_out" || rc=$?
                command_raw "wc -c < $(command_quote "$file")" "$size_out" "$rc"
                bytes=$(< "$size_out")
                rm -f -- "$size_out"
                if (( rc != 0 )); then ciip_web_failure || return 0; fi
            else
                bytes=$(wc -c < "$file") || return 0
            fi
            (( bytes <= 1048576 )) || return 0
            # The same line-continuation rule used for main Apache configuration.
            if command_value awk -v pattern="$pattern" '
                { line=pending $0; pending="" }
                line ~ /(^|[^\\])\\$/ { pending=substr(line,1,length(line)-1); next }
                tolower(line) ~ pattern { found=1 }
                END { if (pending != "" && tolower(pending) ~ pattern) found=1; exit !found }
            ' "$file"; then return 0
            else
                result=$?
                (( result == 1 )) || return 0
            fi
        done < "$snapshot"
    done < <(command_exec awk 'tolower($1)=="documentroot" { line=$0; sub(/^[[:blank:]]*[^[:blank:]]+[[:blank:]]+/,"",line); print line }' "${list[@]}")
    return 1
)

# 0 when declarations introduce access-file names or URL mappings we do not collect.
# Mapping targets may be inside or outside DocumentRoot; this does not establish proxy use.
apache_access_scope_unknown() (
    local files file result
    if ! files="$(apache_config_files)"; then return 0; fi
    [[ -n "$files" ]] || return 0
    while IFS= read -r file; do
        if command_value awk '
            function inspect(line, directive, value) {
                sub(/^[[:blank:]]*/, "", line)
                directive=line; sub(/[[:blank:]].*/, "", directive)
                directive=tolower(directive)
                if (directive ~ /^(alias|aliasmatch|scriptalias|scriptaliasmatch)$/) found=1
                if (directive == "accessfilename") {
                    value=line; sub(/^[^[:blank:]]+[[:blank:]]*/, "", value)
                    sub(/[[:blank:]]*$/, "", value)
                    if (value != ".htaccess" && value != "\".htaccess\"") found=1
                }
            }
            { line=pending $0; pending="" }
            line ~ /(^|[^\\])\\$/ { pending=substr(line,1,length(line)-1); next }
            { inspect(line) }
            END { if (pending != "") inspect(pending); exit !found }
        ' "$file"; then return 0
        else
            result=$?
            (( result == 1 )) || return 0
        fi
    done <<< "$files"
    return 1
)
