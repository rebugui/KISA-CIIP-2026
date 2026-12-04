#!/bin/bash
# Apache 설정 및 모듈 조회.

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
        count="$(awk -v directive="$directive" 'tolower($0) ~ directive {n++}
                     END {print n+0}' "$path")" || return 1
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
            files="$(LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" || return 1
        count_apache_directives "$files" "$directive"
    else
        return 1
    fi
}

# curl is optional. Restrict every connection to an explicit loopback address,
# ignore user curl configuration and proxies, and never follow redirects.
apache_local_request() {
    local scheme="$1" method="$2" host="$3" port="$4" path="$5" loopback="$6" option
    local -a flags=()
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
    [[ "$path" =~ ^/[!-~]*$ && "$path" != //* && "$path" != *'#'* && "$path" != *'\'* ]] || return 1
    if [[ "$loopback" == ::1 ]]; then
        loopback='[::1]'
    elif [[ "$loopback" =~ ^127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        for option in "${BASH_REMATCH[@]:1}"; do
            [[ "$option" == 0 || "$option" != 0* ]] && (( 10#$option < 256 )) || return 1
        done
    else
        return 1
    fi
    if [[ "$host" == *:* ]]; then
        host="${host#\[}"; host="${host%\]}"
        [[ "$host" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
        host="[$host]"
    else
        [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]] || return 1
    fi
    if [[ "$method" == HEAD ]]; then flags+=(--head); else flags+=(-X "$method"); fi
    # Connection metadata only. Certificate authenticity is assessed separately.
    if [[ "$scheme" == https ]]; then flags+=(--insecure); fi
    curl -q --silent --globoff --noproxy '*' --max-time 5 --max-filesize 8388608 \
        --http1.1 --connect-to "${host}:${port}:${loopback}:${port}" \
        "${flags[@]}" --dump-header - --output /dev/null -- "${scheme}://${host}:${port}${path}"
}

# A status and headers from the last complete final response.
apache_response_field() {
    LC_ALL=C awk -v field="$1" '
        { sub(/\r$/, "") }
        /^HTTP\/1\.[01] [0-9][0-9][0-9]([[:space:]]|$)/ {
            status = $2; count = 0; value = ""; complete = 0; next
        }
        /^$/ { complete = 1; next }
        tolower(substr($0,1,index($0,":")-1)) == field {
            text = substr($0,index($0,":")+1); sub(/^[ \t]+/,"",text); sub(/[ \t]+$/,"",text)
            value = text; count++
        }
        END {
            if (!complete || status < 200 || status > 599) exit 1
            if (field == "status") print status
            else if (count == 1) print value
            else if (count > 1) exit 2
        }
    '
}

apache_dav() {
    local headers status dav
    headers=$(apache_local_request http OPTIONS "$1" "$2" "$3" "$4") || return 0
    status=$(apache_response_field status <<< "$headers") || return 0
    dav=$(apache_response_field dav <<< "$headers") || return 0
    if [[ "$status" == 2?? && -n "$dav" ]]; then printf '%s\n' DAV; fi
}

apache_tls() {
    local headers status
    if headers=$(apache_local_request https HEAD "$1" "$2" / "$3") &&
       apache_response_field status <<< "$headers" >/dev/null; then
        printf 'GOOD TLS\n'
    elif headers=$(apache_local_request http HEAD "$1" "$2" / "$3") &&
         status=$(apache_response_field status <<< "$headers"); then
        printf 'VULNERABLE HTTP %s\n' "$status"
    else
        printf 'MANUAL\n'
    fi
}

apache_redirect() {
    local headers status location authority expected="$4" expected_port="$5" verdict=MANUAL
    headers=$(apache_local_request http GET "$1" "$2" "$3" "$6") &&
        status=$(apache_response_field status <<< "$headers") || { printf 'MANUAL 0\n'; return; }
    case "$status" in
        2??) verdict=VULNERABLE ;;
        301|302|303|307|308)
            location=$(apache_response_field location <<< "$headers") || { printf 'MANUAL %s\n' "$status"; return; }
            if [[ "$location" != *[![:graph:]]* && "$location" != *'\'* ]]; then
                if [[ "$expected" == *:* && "$expected" != \[*\] ]]; then expected="[$expected]"; fi
                authority="${location#*://}"; authority="${authority%%[/?#]*}"
                authority=$(printf %s "$authority" | tr '[:upper:]' '[:lower:]')
                expected=$(printf %s "$expected" | tr '[:upper:]' '[:lower:]')
                if [[ "$location" == https://* && ( "$authority" == "$expected:$expected_port" ||
                     ( "$authority" == "$expected" && "$expected_port" == 443 ) ) ]]; then
                    verdict=GOOD
                else
                    verdict=VULNERABLE
                fi
            fi ;;
    esac
    printf '%s %s\n' "$verdict" "$status"
}

apache_limits() {
    local download="$2" path limited=0 unlimited=0 unknown=0 verdict=MANUAL
    shift 2
    for path in "$@"; do
        if [[ "$path" =~ ^0{1,19}$ ]]; then ((unlimited+=1))
        elif [[ "$path" =~ ^[0-9]{1,19}$ ]]; then ((limited+=1))
        else ((unknown+=1)); fi
    done
    if (( unlimited )) || [[ "$download" == UNLIMITED ]]; then verdict=VULNERABLE
    elif (( limited && !unknown )) && [[ "$download" == LIMITED || "$download" == DISABLED ]]; then verdict=GOOD
    fi
    printf '%s %d %d %d\n' "$verdict" "$limited" "$unlimited" "$unknown"
}

apache_snapshot() {
    [[ -f "$1" && ! -L "$1" && -r "$1" ]] || return 1
    head -c 8388609 < "$1" > "$2" && (( $(wc -c < "$2") <= 8388608 ))
}

# Review each response separately. A malformed or partial block cannot confirm
# clean headers; for a positive assessment require both success and error.
apache_header_scan() {
    LC_ALL=C awk '
        function reset_block() { status=0; bad=0; leaks=0; unknown=0; proxy=0 }
        {
            sub(/\r$/, "")
            if (!$0) {
                if (!status) next
                if (bad) incomplete=1
                else if (!proxy) {
                    exposed+=leaks; incomplete+=unknown
                    if (status >= 200 && status < 300) ok=1
                    if (status >= 400) error_response=1
                }
                reset_block(); next
            }
            if (!status) {
                if ($0 !~ /^HTTP\/(1\.[01]|[23](\.0)?) [1-5][0-9][0-9]( |$)/) { bad=1; incomplete=1 }
                status=$2+0; proxy=(tolower($0) ~ /^http\/1\.[01] 200 connection established[ \t]*$/)
                next
            }
            colon=index($0,":"); name=tolower(substr($0,1,colon-1)); value=tolower(substr($0,colon+1))
            if ($0 ~ /[^ -~\t]/ || !colon || name !~ /^[a-z0-9!#$%&*+.^_`|~-]+$/ || $0 ~ /\r/) { bad=1; next }
            gsub(/^[ \t]+|[ \t]+$/, "",value)
            if (!value) next
            if (name ~ /^(server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-runtime-version)$/) {
                if (name ~ /-version$/ || value ~ /\/v?[0-9]|[0-9]+\.[0-9]+|(^|[^a-z0-9])(linux|windows|ubuntu|debian|centos|rhel|sunos|solaris|freebsd|aix|libc|x86_64|aarch64)([^a-z0-9]|$)/) leaks++
                else if (name == "x-powered-by") {
                    if (value ~ /(^|[^a-z0-9])(jeus|webtob|servlet|jsp|java|php|asp\.net)([^a-z0-9]|$)/) leaks++
                    else unknown++
                }
            }
        }
        END { printf "%d %d %d\n", exposed, (!ok || !error_response || incomplete || status || bad) ? 1 : 0, (incomplete || status || bad) ? 1 : 0 }
    ' "$1"
}

apache_headers() (
    local path counts found partial checked=0 exposed=0 incomplete=0 verdict=MANUAL tmp
    tmp=$(mktemp) || exit 1
    trap 'rm -f -- "$tmp"' EXIT
    for path in "$@"; do
        if apache_snapshot "$path" "$tmp" && counts=$(apache_header_scan "$tmp"); then
            read -r found partial _ <<< "$counts"
            checked=$((checked+1)); exposed=$((exposed+found)); incomplete=$((incomplete+partial))
        else incomplete=$((incomplete+1)); fi
    done
    if (( exposed )); then verdict=VULNERABLE
    elif (( checked && !incomplete )); then verdict=GOOD; fi
    printf '%s %d %d %d\n' "$verdict" "$checked" "$exposed" "$incomplete"
)

# Accept bounded, complete text captures without transfer/content encodings.
# Keep unsupported encodings and ambiguous framing for manual examination.
apache_http_body() {
    local file="$1" expected="$2" target="$3" offset size length details
    details=$(LC_ALL=C awk -v expected="$expected" '
        {
            bytes+=length($0)+1
            sub(/\r$/, "")
            if (NR==1) {
                if ($0 !~ /^HTTP\/(1\.[01]|[23](\.0)?) [0-9][0-9][0-9]( |$)/ || $2!=expected) exit 1
                next
            }
            if (!$0) {
                printf "%d %s\n", bytes, (seen ? len : "-")
                exit
            }
            idx=index($0,":"); name=tolower(substr($0,1,idx-1)); value=tolower(substr($0,idx+1))
            gsub(/^[ \t]+|[ \t]+$/, "",value)
            if (!idx || name !~ /^[a-z0-9-]+$/ || $0 ~ /\r/) exit 1
            if (name=="transfer-encoding" || (name=="content-encoding" && value!="identity")) exit 1
            if (name=="content-length") {
                if (seen++ || value !~ /^[0-9]+$/ || length(value)>8) exit 1
                len=value
            }
        }
    ' "$file") && [[ -n "$details" ]] || return 1
    read -r offset length <<< "$details"
    size=$(wc -c < "$file")
    (( size >= offset )) || return 1
    if [[ "$length" != - ]] && (( size-offset != 10#$length )); then return 1; fi
    tail -c "+$((offset+1))" "$file" > "$target" || return 1
    # Binary content (including NUL) cannot be safely interpreted by text tools.
    LC_ALL=C tr -d '\000' < "$target" | cmp -s - "$target"
}

apache_index() (
    local marker="${1:-}" file tmp
    [[ "$marker" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo MANUAL; return; }
    shift
    tmp=$(mktemp -d) || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    for file in "$@"; do
        apache_snapshot "$file" "$tmp/response" &&
            apache_http_body "$tmp/response" 200 "$tmp/body" || continue
        # Process plain HTML tags only. Embedded documents, scripts, comments
        # and quoted markup need a full HTML interpreter and human review.
        if LC_ALL=C awk -v marker="$marker" '
            { body = body $0 "\n"; if (length(body)>262144) { oversized=1; exit } }
            END {
                lower = tolower(body)
                if (oversized || lower ~ /<!--|<(script|style|base|iframe|template|textarea|plaintext|xmp|noscript|object|svg|math)([ \t\n>\/])/) exit 1
                while (match(body, /<[^<>]*>/)) {
                    if (++tags>4096) exit 1
                    text = substr(body,1,RSTART-1)
                    tag = substr(body,RSTART,RLENGTH)
                    if (text ~ /[<>]/ || tag ~ /["=][^>]*[<>][^>]+>/) exit 1
                    if (title_open) {
                        if (tolower(tag) != "</title>" || text !~ /^Index of \/[A-Za-z0-9._\/-]*$/) exit 1
                        dir = substr(text,10); sub(/\/$/,"",dir); title_open=0
                    } else if (tolower(tag) == "<title>") { title_open=1; titles++ }
                    else if (tag ~ /^<a href="[^"<>]+">$/) {
                        path = substr(tag,10,length(tag)-11)
                        if (path == marker || (titles==1 && path == dir "/" marker)) linked=1
                    }
                    body = substr(body,RSTART+RLENGTH)
                }
                if (title_open || titles != 1 || !linked || body ~ /[<>]/) exit 1
            }
        ' "$tmp/body"; then echo VULNERABLE; return; fi
    done
    echo MANUAL
)

apache_error_pages() (
    local -a required=(404 500) seen=()
    local code approved file mode prev unresolved count=0 bad=0 unknown=0 verdict=MANUAL tmp
    tmp=$(mktemp -d) || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    if [[ "${1:-}" == --required ]]; then
        required=(); shift
        while [[ "${1:-}" =~ ^[45][0-9]{2}$ ]]; do
            case " ${required[*]-} " in *" $1 "*) return 1 ;; esac
            required+=("$1"); shift
        done
        (( ${#required[@]} )) || return 1
    fi
    while (( $# )); do
        mode="$1"; code="${2:-}"; approved=""
        case "$mode" in
            --case) (( $# >= 4 )) || return 1; approved="$3"; file="$4"; shift 4 ;;
            --default) (( $# >= 3 )) || return 1; file="$3"; shift 3 ;;
            *) return 1 ;;
        esac
        case " ${required[*]} " in *" $code "*) ;; *) return 1 ;; esac
        case " ${seen[*]-} " in *" $code "*) return 1 ;; esac
        seen+=("$code")
        if ! apache_snapshot "$file" "$tmp/response" || ! apache_http_body "$tmp/response" "$code" "$tmp/body"; then
            unknown=$((unknown+1)); continue
        fi
        # Inspect completed headers before considering any supplied template.
        LC_ALL=C awk '{ print; if ($0=="" || $0=="\r") exit }' "$tmp/response" > "$tmp/headers"
        read -r prev _ unresolved <<< "$(apache_header_scan "$tmp/headers")"
        if [[ "$mode" == --default || "$prev" != 0 ]] ||
           LC_ALL=C grep -Eiq '(JEUS|WebtoB|nginx|Apache( Tomcat)?|Microsoft-IIS)[/ v]+[0-9]|(java|javax|jakarta|jeus)\.[[:alnum:]_.]+(Exception|Error)|at [[:alnum:]_.$]+\([[:alnum:]_.$]+\.java:[0-9]+\)|traceback \(most recent call last\):' "$tmp/body"; then
            bad=$((bad+1))
        elif [[ "$unresolved" == 0 ]] && ! grep -Eiq 'nginx|<script|<iframe' "$tmp/body" &&
             apache_snapshot "$approved" "$tmp/approved" && [[ -s "$tmp/approved" ]] && cmp -s "$tmp/approved" "$tmp/body"; then
            count=$((count+1))
        else unknown=$((unknown+1)); fi
    done
    unknown=$((unknown+${#required[@]}-${#seen[@]}))
    if (( bad )); then verdict=VULNERABLE
    elif (( count == ${#required[@]} && !unknown )); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "${#required[@]}" "$count" "$bad" "$unknown"
)
