#!/bin/bash

tibero_listener_lines() (
    set -o pipefail
    if [[ "$1" == config ]]; then
        LC_ALL=C grep -Ei "$2" -- "$3" | LC_ALL=C awk "$4"
    else
        cat -- "$3" | LC_ALL=C awk "$4"
    fi
)

inspect_listener_policy() (
    local scope="$1" input bytes dest
    shift
    umask 077
    local scratch
    scratch=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$scratch")" EXIT
    local -a copies=()
    local kind shown filter
    local keys=$'^(\357\273\277)?[[:space:]]*(LSNR_INVITED_IP|LSNR_DENIED_IP|ACCESS_LIST|INCLUDE)'
    for input in "$@"; do
        [[ -f "$input" && ! -L "$input" && -r "$input" ]] || { echo "MANUAL 0"; return; }
        dest="$scratch/input-${#copies[@]}"
        # Never follow a copied symlink. Cap the temporary file even if the source grows.
        dbms_submission "$input"
        bytes=$(command_exec stat -c %s -- "$input" 2>/dev/null ||
                command_exec stat -f %z "$input" 2>/dev/null) || return 1
        [[ "$bytes" =~ ^[0-9]+$ ]] || return 1
        if (( bytes > 8388608 )); then echo "MANUAL 0"; return; fi
        (ulimit -f 16384; command_exec cp -P -- "$input" "$dest") 2>/dev/null || { echo "MANUAL 0"; return; }
        [[ -f "$dest" && ! -L "$dest" ]] || { echo "MANUAL 0"; return; }
        bytes=$(wc -c < "$dest") || return 1
        if (( bytes > 8388608 )); then echo "MANUAL 0"; return; fi
        LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$dest" 2>/dev/null | wc -c >/dev/null || { echo "MANUAL 0"; return; }
        # Only filter the report. The policy parser below reads the untouched copies.
        if (( ${#copies[@]} == 0 )); then
            kind=config
            shown="LC_ALL=C grep -Ei $(command_quote "$keys") -- $(command_quote "$dest")"
            filter='{
                sub(/#.*/, ""); sub(/[[:space:]]+$/, "")
                key=$0; sub(/^\357\273\277/, "", key); sub(/^[[:space:]]+/, "", key)
                sub(/[^[:alnum:]_].*$/, "", key)
                if (toupper(key) ~ /^LSNR_(INVITED|DENIED)_IP(_FILE)?$/ &&
                    $0 ~ /^(\357\273\277)?[[:space:]]*[[:alnum:]_]+[[:space:]]*=/) print
                else print key
            }'
        else
            kind=addresses
            shown="cat -- $(command_quote "$dest")"
            filter='FNR==1 { sub(/^\357\273\277/, "") } { sub(/#.*/, ""); sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); if (length) print }'
        fi
        command_pipeline "$shown | LC_ALL=C awk $(command_quote "$filter")" \
            tibero_listener_lines "$kind" "$keys" "$dest" "$filter" >/dev/null 2>&1 || :
        copies+=("$dest")
    done
    command_exec CIIP_SCOPE="$scope" LC_ALL=C awk '
        BEGIN { scope = ENVIRON["CIIP_SCOPE"] }
        function trim(s) {
            sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
            return s
        }
        function bits(n, width,    result, i) {
            for (i = 0; i < width; i++) {
                result = (n % 2) result
                n = int(n / 2)
            }
            return result
        }
        function ipv4(addr,    fields,n,i,out) {
            n = split(addr, fields, /\./)
            if (n != 4) return ""
            for (i = 1; i <= n; i++) {
                if (fields[i] !~ /^(0|[1-9][0-9]*)$/ || length(fields[i]) > 3 || fields[i]+0 > 255) return ""
                out = out bits(fields[i]+0, 8)
            }
            return out
        }
        function hextets(s,    words,n,i,j,d,out) {
            if (s == "") return ""
            n = split(s, words, ":")
            for (i = 1; i <= n; i++) {
                if (length(words[i]) > 4 || words[i] !~ /^[0-9a-fA-F]+$/) return "!"
                for (j = length(words[i]); j < 4; j++) out = out "0000"
                for (j = 1; j <= length(words[i]); j++) {
                    d = index("0123456789abcdef", tolower(substr(words[i], j, 1))) - 1
                    out = out bits(d, 4)
                }
            }
            return out
        }
        function ipv6(addr,    pos,head,tail,missing,t,i,v4) {
            if (index(addr, ".")) {
                t = addr
                sub(/^.*:/, "", t)
                if (t == addr || ipv4(t) == "") return ""
                split(t, v4, /\./)
                addr = substr(addr, 1, length(addr) - length(t)) sprintf("%x:%x", v4[1]*256+v4[2], v4[3]*256+v4[4])
            }
            pos = index(addr, "::")
            if (!pos) {
                head = hextets(addr)
                return length(head) == 128 ? head : ""
            }
            head = hextets(substr(addr, 1, pos-1))
            tail = hextets(substr(addr, pos+2))
            missing = 128 - length(head) - length(tail)
            if (head == "!" || tail == "!" || missing < 16) return ""
            for (i = 0; i < missing; i++) head = head "0"
            return head tail
        }
        # A prefix set represents its union. Collapse siblings as soon as both are present.
        function covered(seen, key) {
            while (length(key) >= 2) {
                if (key in seen) return 1
                key = substr(key, 1, length(key)-1)
            }
            return 0
        }
        function remember(seen, key,    parent,other) {
            if (covered(seen, key)) return
            while (length(key) > 2) {
                parent = substr(key, 1, length(key)-1)
                other = parent (substr(key, length(key)) == "1" ? "0" : "1")
                if (!(other in seen)) break
                delete seen[other]
                key = parent
            }
            seen[key] = 1
        }
        function family_prefix(addr, prefix,    binary,version) {
            version = index(addr, ":") ? 6 : 4
            binary = version == 6 ? ipv6(addr) : ipv4(addr)
            if (binary == "" || prefix !~ /^[0-9]+$/ || prefix+0 > length(binary)) return ""
            return version ":" substr(binary, 1, prefix+0)
        }
        function invalid() { bad = 1; exit }
        FNR == 1 { sub(/^\357\273\277/, "") }
        {
            sub(/#.*/, ""); line = trim($0)
            if (line == "") next
            if (FILENAME == ARGV[2]) {
                external_lines[++external_count] = line
                next
            }
            assignments++
            equal = index(line, "=")
            if (!equal) invalid()
            key = toupper(trim(substr(line, 1, equal-1)))
            if (key !~ /^[A-Z0-9_]+$/ || key ~ /^INCLUDE/) invalid()
            val = trim(substr(line, equal+1))
            quote = substr(val, 1, 1)
            if (quote == "\"" || quote == sprintf("%c", 39)) {
                if (length(val) < 2 || substr(val, length(val)) != quote) invalid()
                val = substr(val, 2, length(val)-2)
            }
            property(key, val)
        }
        END {
            if (bad || scope !~ /^(ipv4|ipv6|both)$/) print "MANUAL", 0
            else evaluate()
        }
        function property(key, val) {
            if (key ~ /^(LSNR_INVITED_IP|LSNR_DENIED_IP)(_FILE)?$/) {
                if (key in setting) invalid()
                setting[key] = val
            } else if (key ~ /^(ACCESS_LIST|LSNR_INVITED_IP|LSNR_DENIED_IP)/) invalid()
        }
        function parse_line(line,    entries,n,i,addr,prefix,sep,key) {
            n=split(line, entries, ";")
            for (i=1; i<=n; i++) {
                addr=trim(entries[i]); if (!length(addr)) continue
                sep=index(addr,"/")
                if (sep) {
                    prefix=substr(addr,sep+1); addr=substr(addr,1,sep-1)
                } else prefix=index(addr,":") ? 128 : 32
                key=family_prefix(addr,prefix)
                if (key == "") return 0
                total++
                remember(networks,key)
            }
            return 1
        }
        function evaluate(    i,reference,invited) {
            reference=setting["LSNR_INVITED_IP_FILE"]; invited=setting["LSNR_INVITED_IP"]
            if (length(invited) > 255 || (reference != "" && invited != "") ||
                ((reference != "") != (ARGC == 3)) || (reference != "" && reference !~ /^\//)) {
                print "MANUAL", 0; return
            }
            if (reference != "") {
                for (i=1;i<=external_count;i++) if (!parse_line(external_lines[i])) { print "MANUAL", 0; return }
            } else if (invited != "") {
                if (!parse_line(invited)) { print "MANUAL", 0; return }
            } else {
                # A deny list still admits every other address. A file or a /0 entry needs review.
                if (!assignments || setting["LSNR_DENIED_IP_FILE"] != "" || setting["LSNR_DENIED_IP"] ~ /\/0([^0-9]|$)/)
                    print "MANUAL", 0
                else print "VULNERABLE", 0
                return
            }
            if (!total) { print "MANUAL", 0; return }
            print ((scope != "ipv6" && ("4:" in networks)) || (scope != "ipv4" && ("6:" in networks)) ? "VULNERABLE" : (("4:" in networks) || ("6:" in networks) ? "MANUAL" : "GOOD")), total
            if (external_count) {
                for (i=1; i<=external_count; i++) print "- LSNR_INVITED_IP_FILE 주소: " external_lines[i]
            } else print "- LSNR_INVITED_IP=" invited
        }
    ' "${copies[@]}"
)
