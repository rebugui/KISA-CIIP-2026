#!/bin/bash
# curl is optional. Restrict every connection to an explicit loopback address,
# ignore user curl configuration and proxies, and never follow redirects.
web_local_request() {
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
    local -a request=(curl -q --silent --globoff --noproxy '*' --max-filesize 8388608 \
        --http1.1 --connect-to "${host}:${port}:${loopback}:${port}" \
        "${flags[@]}" --dump-header - --output /dev/null --)
    local url="${scheme}://${host}:${port}${path}"
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then "${request[@]}" "$url"; return; fi
    source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1
    web_record_request
}

# The redirect and DAV checks still consume curl's original headers. Only
# the status and selected fields from the same request go into the log.
web_record_request() (
    local copy shown="" arg target="$url" program rc=0
    copy=$(ciip_web_temp) || return 125
    trap "$(printf 'rm -f -- %q' "$copy")" EXIT
    program='
        BEGIN { method=ENVIRON["CIIP_HTTP_METHOD"] }
        { sub(/\r$/, "") }
        /^HTTP\/[0-9.]+ [0-9][0-9][0-9]( |$)/ {print; next}
        method=="OPTIONS" && tolower($0) ~ /^dav:/ {print; next}
        method=="GET" && tolower($0) ~ /^location:/ {
            count++; print
            sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t]+$/, "")
            query=index($0,"?") ? "yes" : "no"
            if ($0 ~ /[^!-~]|\\/ || length($0)==0) { kind="invalid"; next }
            if (match($0,/^([a-zA-Z][a-zA-Z0-9+.-]*:)?\/\//)) {
                kind=(RLENGTH==2 ? "network" : "absolute")
                scheme=(RLENGTH==2 ? "http" : tolower(substr($0,1,RLENGTH-3)))
                authority=substr($0,RLENGTH+1); sub(/[\/?#].*$/, "", authority)
                user=(sub(/^.*@/,"",authority) ? "yes" : "no")
                if (authority !~ /^([a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(:[0-9]+)?$/) kind="invalid"
            } else kind=($0 ~ /^[a-zA-Z][a-zA-Z0-9+.-]*:/ ? "other" : "relative")
        }
        END {
            if (method!="GET") exit
            print "Location count:", count+0
            if (count==1) {
                print "Location type:",kind,"query:",query
                if (kind=="absolute" || kind=="network")
                    print "Origin:",scheme "://" authority,"userinfo:",user
            }
        }'
    for arg in "${request[@]}" "$target"; do shown+="$(command_quote "$arg") "; done
    shown+="| tee $(command_quote "$copy") | LC_ALL=C CIIP_HTTP_METHOD=$(command_quote "$method") awk $(command_quote "$program")"
    ciip_web_output "$shown" web_filter_request >/dev/null || rc=$?
    (( rc == 0 )) || return "$rc"
    cat -- "$copy" || { [[ $? == 141 ]] || ciip_web_failure; }
)

web_filter_request() {
    local -a codes
    "${request[@]}" "$url" | tee "$copy" | LC_ALL=C CIIP_HTTP_METHOD="$method" awk "$program" &&
        codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    (( codes[1] == 0 && codes[2] == 0 )) || { ciip_web_failure; return 125; }
    return "${codes[0]}"
}

# A status and headers from the last complete final response.
web_response_field() {
    LC_ALL=C CIIP_HTTP_FIELD="$1" awk '
        BEGIN { field=ENVIRON["CIIP_HTTP_FIELD"] }
        { sub(/\r$/, "") }
        /^HTTP\/1\.[01] [0-9][0-9][0-9]([[:space:]]|$)/ {
            if ($2 < 200 && ++interim > 16) invalid = 1
            status = $2; count = 0; value = ""; complete = 0; next
        }
        /^$/ { complete = 1; next }
        tolower(substr($0,1,index($0,":")-1)) == field {
            text = substr($0,index($0,":")+1); sub(/^[ \t]+/,"",text); sub(/[ \t]+$/,"",text)
            # DAV is a list header (RFC 4918), so its lines are read together.
            value = (field == "dav" && count && value != "" ? value ", " : "") text; count++
        }
        END {
            if (invalid || !complete || status < 200 || status > 599) exit 1
            if (field == "status") print status
            else if (count == 1 || (field == "dav" && count)) print value
            else if (count > 1) exit 2
        }
    '
}

web_dav() {
    local headers status dav
    headers=$(web_local_request http OPTIONS "$1" "$2" "$3" "$4") || return 0
    status=$(web_response_field status <<< "$headers") || return 0
    dav=$(web_response_field dav <<< "$headers") || return 0
    if [[ "$status" == 2?? && -n "$dav" ]]; then printf '%s\n' DAV; fi
}

web_tls() {
    local headers status
    if headers=$(web_local_request https HEAD "$1" "$2" / "$3") &&
       web_response_field status <<< "$headers" >/dev/null; then
        printf 'GOOD TLS\n'
    elif headers=$(web_local_request http HEAD "$1" "$2" / "$3") &&
         status=$(web_response_field status <<< "$headers"); then
        case "$status" in
            2??|3??) printf 'VULNERABLE HTTP %s\n' "$status" ;;
            *) printf 'MANUAL HTTP %s\n' "$status" ;;
        esac
    else
        printf 'MANUAL\n'
    fi
}

# Compare redirect origins without resolving names or contacting Location.
web_redirect_target() {
    LC_ALL=C CIIP_HTTP_HOST="$1" CIIP_HTTP_PORT="$2" awk '
        BEGIN { expected=ENVIRON["CIIP_HTTP_HOST"]; expected_port=ENVIRON["CIIP_HTTP_PORT"] }
        function ipv6_part(s,    n,i,g,parts,out,j,ip,bytes) {
            if (!length(s)) return ""
            n=split(s,parts,":")
            for (i=1;i<=n;i++) {
                g=parts[i]
                if (index(g,".")) {
                    if (i!=n || split(g,bytes,"\\.")!=4) return "!"
                    for (j=1;j<=4;j++) {
                        if (bytes[j] !~ /^[0-9]+$/ || bytes[j] ~ /^0[0-9]/ || length(bytes[j])>3 || bytes[j]+0>255) return "!"
                    }
                    out=out sprintf("%02x%02x%02x%02x",bytes[1],bytes[2],bytes[3],bytes[4])
                } else {
                    if (!length(g) || length(g)>4 || g !~ /^[0-9a-f]+$/) return "!"
                    out=out substr("0000",1,4-length(g)) g
                }
            }
            return out
        }
        function ipv6(s,    sep,left,right) {
            s=tolower(s); sep=index(s,"::")
            if (!sep) {
                left=ipv6_part(s); return (length(left)==32 ? left : "!")
            }
            if (index(substr(s,1,sep-1),".")) return "!"
            left=ipv6_part(substr(s,1,sep-1)); right=ipv6_part(substr(s,sep+2))
            if (left=="!" || right=="!" || length(left right)>=32) return "!"
            return left substr("00000000000000000000000000000000",1,32-length(left right)) right
        }
        function hostname(s) {
            s=tolower(s)
            if (substr(s,1,1)=="[" && substr(s,length(s))=="]") return ipv6(substr(s,2,length(s)-2))
            if (!length(s) || length(s)>253 || s !~ /^[a-z0-9.-]+$/ || s ~ /(^|\.)-|-(\.|$)|^\.|\.\./) return "!"
            return "dns:" s
        }
        function port(s) { return s ~ /^[0-9]+$/ && length(s)<=5 && s+0>=1 && s+0<=65535 }
        function verdict(url,    host,authority,endbr,tail,p,user,scheme,at) {
            if (sub(/^[?]/,"",expected)) open_host=1
            if (sub(/^[?]/,"",expected_port)) open_port=1
            if (index(expected,":") && substr(expected,1,1)!="[") expected="[" expected "]"
            expected=hostname(expected)
            if (expected=="!" || !port(expected_port) || !length(url) || url ~ /[^!-~]|\\/) return "MANUAL"
            if (url ~ /^\/\//) { scheme="http"; authority=substr(url,3) }
            else if (match(url,/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//)) {
                scheme=tolower(substr(url,1,RLENGTH-3)); authority=substr(url,RLENGTH+1)
            } else if (url ~ /^[a-zA-Z][a-zA-Z0-9+.-]*:/) return "MANUAL"
            else return "VULNERABLE"
            sub(/[\/?#].*$/,"",authority)
            at=index(authority,"@")
            if (at) { authority=substr(authority,at+1); user=1 }
            if (substr(authority,1,1)=="[") {
                endbr=index(authority,"]"); if (!endbr) return "MANUAL"
                host=substr(authority,1,endbr); tail=substr(authority,endbr+1)
            } else {
                host=authority; sub(/:.*/,"",host); tail=substr(authority,length(host)+1)
            }
            host=hostname(host); p=(scheme=="https" ? 443 : 80)
            if (length(tail)) {
                if (substr(tail,1,1)!=":" || !port(substr(tail,2))) return "MANUAL"
                p=substr(tail,2)+0
            }
            if (host=="!") return "MANUAL"
            if (scheme!="https" || user) return "VULNERABLE"
            if (host==expected && p==expected_port+0) return "GOOD"
            if ((host!=expected && !open_host) || (p!=expected_port+0 && !open_port)) return "VULNERABLE"
            return "MANUAL"
        }
        { print verdict($0) }
    '
}

web_redirect() {
    local headers status location expected="$4" expected_port="$5" verdict=MANUAL
    headers=$(web_local_request http GET "$1" "$2" "$3" "$6") &&
        status=$(web_response_field status <<< "$headers") || { printf 'MANUAL 0\n'; return; }
    case "$status" in
        2??) verdict=VULNERABLE ;;
        301|302|303|307|308)
            location=$(web_response_field location <<< "$headers") || { printf 'MANUAL %s\n' "$status"; return; }
            verdict=$(web_redirect_target "$expected" "$expected_port" <<< "$location") ;;
    esac
    printf '%s %s\n' "$verdict" "$status"
}

web_limits() {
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

web_snapshot() {
    [[ -f "$1" && ! -L "$1" && -r "$1" ]] || return 1
    local rc size
    local -a codes
    head -c 8388609 < "$1" | cat > "$2" && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    rc=${codes[1]}
    (( rc )) || rc=${codes[0]}
    if declare -F command_raw >/dev/null; then
        command_raw "head -c 8388609 < $(command_quote "$1") | cat > $(command_quote "$2")" /dev/null "$rc"
    fi
    if (( codes[1] != 0 )); then
        if declare -F command_log_failed >/dev/null; then command_log_failed; fi
        return 125
    fi
    (( codes[0] == 0 )) || return 1
    size=$(wc -c < "$2") && (( size <= 8388608 )) || return 1
    # Vendor configuration snapshots are recorded by their own readers.
    if [[ -n "${CIIP_COMMAND_LOG:-}" && ( "${3:-}" == headers || "${2##*/}" == raw || "${2##*/}" == response ||
            "${2##*/}" == approved || "${2##*/}" == template || "${2##*/}" == policy ) ]]; then
        if [[ "${3:-}" == headers ]] && declare -F ciip_reference_begin >/dev/null; then
            # 판정용 사본은 이미 확인했다. 별도 기록 실패는 판독 실패가 아니다.
            if ciip_reference_begin; then
                command_raw "cat -- $(command_quote "$2")" "$2" 0
                ciip_reference_end
            fi
        else
            command_exec cat -- "$2" >/dev/null || return 1
        fi
    fi
    return 0
}

# Review each response separately. A malformed or partial block cannot confirm
# clean headers; for a positive assessment require both success and error.
web_header_scan() {
    # Reject damaged captures before awk processes them in the byte locale.
    if ! LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$1" >/dev/null 2>&1 ||
       ! LC_ALL=C tr -d '\000' < "$1" | cmp -s - "$1"; then
        printf '0 1 1\n'
        return 1
    fi
    LC_ALL=C awk -v scope="${2:-}" '
        function discloses(value) { return value ~ /\/v?[0-9]|(^|[^a-z0-9_])[0-9]+(\.[0-9]+)+([^a-z0-9_]|$)|(^|[^a-z0-9_])(unix|linux|windows|win32|win64|ubuntu|debian|centos|fedora|red hat|rhel|suse|sunos|solaris|freebsd|darwin|hp-ux|aix|libc|x86_64|aarch64)([^a-z0-9_]|$)/ }
        function runtime(value) { return value ~ /(^|[^a-z0-9_])(jeus|webtob|servlet|jsp|java|php|asp\.net)([^a-z0-9_]|$)/ }
        function reset_block() { status=0; bad=0; leaks=0; unknown=0; proxy=0 }
        NR == 1 { sub(/^\357\273\277/, "") }
        {
            sub(/\r$/, "")
            if (!$0) {
                if (!status) { extra_blank=1; next }
                if (bad) incomplete=1
                else if (!proxy) {
                    parsed=1
                    exposed+=leaks; incomplete+=unknown
                    if (status >= 200 && status < 300) ok=1
                    if (status >= 400) error_response=1
                }
                reset_block(); next
            }
            if (!status) {
                if (extra_blank) incomplete=1
                extra_blank=0
                if ($0 ~ /[\001-\010\012-\037\177]/ || $0 !~ /^HTTP\/(1\.[01]|[23](\.0)?) [1-5][0-9][0-9]( |$)/) { bad=1; incomplete=1 }
                status=$2+0; proxy=(tolower($0) ~ /^http\/1\.[01] 200 connection established[ \t]*$/)
                next
            }
            colon=index($0,":"); name=tolower(substr($0,1,colon-1)); value=tolower(substr($0,colon+1))
            if ($0 ~ /[\001-\010\012-\037\177]/ || !colon || name !~ /^[a-z0-9!#$%&\047*+.^_`|~-]+$/ || $0 ~ /\r/) { bad=1; next }
            gsub(/^[ \t]+|[ \t]+$/, "",value)
            if (!value) next
            # Only the Via comment names a product; its protocol and host are not versions.
            if (name=="via") {
                depth=0; comment=""; found=0; foreign=0
                for (i=1;i<=length(value);i++) {
                    c=substr(value,i,1)
                    if (c=="(") depth++
                    if (depth) comment=comment c
                    if (depth && (c==")" || i==length(value))) {
                        if (c==")") depth--
                        if (!depth || i==length(value)) {
                            gsub(/[\200-\377]/, "_", comment)
                            if (discloses(comment)) {
                                # Another product may be a front proxy, not the inspected server.
                                if (comment ~ /(apache|apache tomcat|apache-coyote|nginx|jeus|webtob|microsoft-iis|microsoft-httpapi)\//) found=1
                                else foreign=1
                            }
                            comment=""
                        }
                    }
                }
                if (found) leaks++; else if (foreign) unknown++
            }
            if (name ~ /^(server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-runtime-version)$/) {
                token_value=value
                gsub(/[\200-\377]/, "_", token_value)
                if (name ~ /-version$/ || discloses(token_value) || (name=="x-powered-by" && runtime(token_value))) leaks++
                else if (discloses(value) || name=="x-powered-by") unknown++
            }
        }
        END {
            printf "%d %d %d", exposed, (!ok || !error_response || incomplete || status || bad) ? 1 : 0, (incomplete || status || bad) ? 1 : 0
            if (scope=="scope") printf " %d", parsed
            print ""
        }
    ' "$1"
}

# The status line and product headers of each response, for the report.
web_header_names() {
    LC_ALL=C awk '
        NR==1 { sub(/^\357\273\277/, "") }
        { sub(/\r$/, ""); gsub(/[\001-\010\012-\037\177]/, "?") }
        !block && /^HTTP\// { text=text (text=="" ? "" : "; ") "HTTP " $2; block=1; next }
        length($0)==0 { block=0; next }
        block && tolower($0) ~ /^(server|via|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-runtime-version):/ { text=text ", " $0 }
        END { print (text=="" ? "응답 형식 확인 불가" : text) }
    ' "$1"
}

# With web_evidence_details=1, web_headers and web_error_pages print one "- ..."
# line per supplied response after the counts on the first line.
web_headers() (
    local path counts found partial checked=0 exposed=0 incomplete=0 verdict=MANUAL tmp details=""
    local parsed readable=0 scope=""
    tmp=$(umask 077; mktemp) && [[ -f "$tmp" && ! -L "$tmp" ]] || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    for path in "$@"; do
        if web_snapshot "$path" "$tmp" headers && counts=$(web_header_scan "$tmp" "${web_evidence_details:-}"); then
            read -r found partial _ parsed <<< "$counts"
            [[ "$parsed" != 1 ]] || readable=$((readable+1))
            checked=$((checked+1)); exposed=$((exposed+found)); incomplete=$((incomplete+partial))
            details+=$'\n'"- 응답 ${path//[[:cntrl:]]/?}: $(web_header_names "$tmp")"
        else
            incomplete=$((incomplete+1))
            details+=$'\n'"- 응답 ${path//[[:cntrl:]]/?}: 확인 불가 (파일을 읽지 못했거나 형식이 맞지 않음)"
        fi
    done
    if (( exposed )); then verdict=VULNERABLE
    elif (( checked && !incomplete )); then verdict=GOOD; fi
    # web_headers는 서브셸에서 실행하므로 기록 오류도 결과에 전달한다.
    if [[ "${CIIP_REFERENCE_LOST:-0}" == 1 ]]; then
        details+=$'\n- 참고 응답 헤더 원본: 확인 불가 (임시 저장 실패)'
    fi
    [[ -n "${web_evidence_details:-}" ]] || details=""
    # JEUS·WebtoB 표시 전용. 판정에 쓰는 스캔 성공 파일 수와 구분한다.
    [[ "${web_evidence_details:-}" != scope ]] || scope=" $readable"
    printf '%s %d %d %d%s%s\n' "$verdict" "$checked" "$exposed" "$incomplete" "$scope" "$details"
)

web_header_summary() {
    local submitted="$1" checked="$2" exposed="$3" incomplete="$4" readable="$5"
    local exposure="${exposed}건"
    if [[ "$submitted" == 0 ]]; then
        printf -- '- 서버 정보 노출: 입력 없음, 확인 불가'
        return
    fi
    if [[ "$incomplete" == 0 ]]; then
        printf -- '- 확인한 증적: %s개\n' "$checked"
    else
        if [[ "$readable" == "$submitted" ]]; then
            printf -- '- 응답을 확인한 증적: 전체 %s개\n' "$readable"
        else
            printf -- '- 응답을 확인한 증적: %s개 / 제출 %s개\n' "$readable" "$submitted"
        fi
        if [[ "$checked" == 0 ]]; then exposure="확인 불가 (읽은 증적 없음)"
        elif [[ "$readable" == 0 ]]; then exposure="확인 불가 (해석 가능한 응답 없음)"
        else exposure+=" (확인한 응답 기준)"; fi
    fi
    printf -- '- 서버 정보 노출: %s\n- 확인 필요: %s개' "$exposure" "$incomplete"
}

# Accept bounded, complete text captures without transfer/content encodings.
# Keep unsupported encodings and ambiguous framing for manual examination.
web_http_body() {
    local file="$1" expected="$2" target="$3" offset size length details
    details=$(LC_ALL=C CIIP_HTTP_STATUS="$expected" awk '
        BEGIN { expected=ENVIRON["CIIP_HTTP_STATUS"] }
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

web_index() (
    local product="apache"
    if [[ "${1:-}" == --tomcat ]]; then product=tomcat; shift; fi
    local marker="${1:-}" file tmp
    [[ "$marker" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo MANUAL; return; }
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    for file in "$@"; do
        web_snapshot "$file" "$tmp/response" &&
            web_http_body "$tmp/response" 200 "$tmp/body" || continue
        # Process plain HTML tags only. Embedded documents, scripts, comments
        # and quoted markup need a full HTML interpreter and human review.
        if LC_ALL=C CIIP_HTTP_MARKER="$marker" CIIP_HTTP_PRODUCT="$product" awk '
            BEGIN { marker=ENVIRON["CIIP_HTTP_MARKER"]; product=ENVIRON["CIIP_HTTP_PRODUCT"] }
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
                        if (tolower(tag) != "</title>") exit 1
                        if (product=="tomcat") {
                            gsub(/&#47;/,"/",text)
                            if (text !~ /^Directory Listing For \[\/[A-Za-z0-9._\/-]*\]$/) exit 1
                            dir=substr(text,24,length(text)-24)
                        } else {
                            if (text !~ /^Index of \/[A-Za-z0-9._\/-]*$/) exit 1
                            dir=substr(text,10)
                        }
                        sub(/\/$/,"",dir); title_open=0
                    } else if (tolower(tag) == "<title>") { title_open=1; titles++ }
                    else if (tag ~ /^<a href="[^"<>]+">$/) {
                        path = substr(tag,10,length(tag)-11)
                        suffix=dir "/" marker
                        if (path == marker || (titles==1 && path == suffix)) linked=1
                        if (product=="tomcat" && titles==1 && path ~ /^\/[A-Za-z0-9._\/-]+$/ &&
                            path !~ /\/\/|\/\.\.?\// && length(path)>length(suffix) &&
                            substr(path,length(path)-length(suffix)+1)==suffix) linked=1
                    }
                    body = substr(body,RSTART+RLENGTH)
                }
                if (title_open || titles != 1 || !linked || body ~ /[<>]/) exit 1
            }
        ' "$tmp/body"; then echo VULNERABLE; return; fi
    done
    echo MANUAL
)

web_error_pages() (
    local -a required=(404 500) seen=()
    local code approved file mode prev unresolved count=0 bad=0 unknown=0 verdict=MANUAL tmp details="" state
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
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
        if ! web_snapshot "$file" "$tmp/response" || ! web_http_body "$tmp/response" "$code" "$tmp/body"; then
            unknown=$((unknown+1))
            details+=$'\n'"- 오류 코드 $code: 확인 불가 (응답 파일을 읽지 못했거나 응답 코드·형식이 맞지 않음, ${file//[[:cntrl:]]/?})"
            continue
        fi
        # Inspect completed headers before considering any supplied template.
        LC_ALL=C awk '{ print; if ($0=="" || $0=="\r") exit }' "$tmp/response" > "$tmp/headers"
        read -r prev _ unresolved <<< "$(web_header_scan "$tmp/headers")"
        if [[ "$prev" != 0 ]] ||
           LC_ALL=C grep -Eiq '(JEUS|WebtoB|nginx|Apache( Tomcat)?|Microsoft-IIS)[/ v]+[0-9]|(java|javax|jakarta|jeus)\.[[:alnum:]_.]+(Exception|Error)|at [[:alnum:]_.$]+\([[:alnum:]_.$]+\.java:[0-9]+\)|traceback \(most recent call last\):' "$tmp/body"; then
            bad=$((bad+1)); state="기본 페이지 또는 정보 노출"
        elif [[ "$unresolved" == 0 ]] && ! grep -Eiq 'nginx|<script|<iframe' "$tmp/body" &&
             web_snapshot "$approved" "$tmp/approved" && [[ -s "$tmp/approved" ]] && cmp -s "$tmp/approved" "$tmp/body"; then
            count=$((count+1)); state="승인 내용과 일치"
        else unknown=$((unknown+1)); state="승인 내용과 일치 여부 확인 필요"; fi
        details+=$'\n'"- 오류 코드 $code: $state (${file//[[:cntrl:]]/?})"
    done
    unknown=$((unknown+${#required[@]}-${#seen[@]}))
    for code in "${required[@]}"; do
        case " ${seen[*]-} " in *" $code "*) ;; *) details+=$'\n'"- 오류 코드 $code: 응답 미제출" ;; esac
    done
    [[ -n "${web_evidence_details:-}" ]] || details=""
    if (( bad )); then verdict=VULNERABLE
    elif (( count == ${#required[@]} && !unknown )); then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "${#required[@]}" "$count" "$bad" "$unknown" "$details"
)
