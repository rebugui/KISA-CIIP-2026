#!/bin/bash
source "$SCRIPT_DIR/lib/bounded_check.sh" || return 1

# Verify the supplied certificate name and chain while connecting exclusively to loopback.
webtob_tls_handshake() (
    local host="$1" port="$2" loopback="$3" ca="$4" out="$5"
    local -a flags=(-verify_return_error)
    # Some TLS peers close the transport without close_notify after a successful handshake.
    if [[ "$(openssl s_client -help 2>&1 || :)" == *-ignore_unexpected_eof* ]]; then
        flags+=(-ignore_unexpected_eof)
    fi
    if [[ "$host" == *:* || "$host" =~ ^[0-9.]+$ ]]; then
        flags+=(-verify_ip "$host")
    else
        flags+=(-verify_hostname "$host" -servername "$host")
    fi
    [[ -z "$ca" ]] || flags+=(-CAfile "$ca")
    [[ "$loopback" != *:* ]] || loopback="[$loopback]"
    local rc=0 shown arg
    ciip_bounded_check 5 openssl s_client -connect "$loopback:$port" "${flags[@]}" \
        </dev/null > "$out" 2>&1 || rc=$?
    if declare -F command_raw >/dev/null; then
        shown="openssl s_client -connect $(command_quote "$loopback:$port")"
        for arg in "${flags[@]}"; do shown+=" $(command_quote "$arg")"; done
        command_raw "$shown < /dev/null > $(command_quote "$out") 2>&1" /dev/null "$rc"
    fi
    (( rc == 0 )) && LC_ALL=C grep -Eq '^[[:space:]]*Verify return code: 0 \(ok\)' "$out"
)

webtob_tls_inspect() (
    umask 077
    local dir path format host port ca="" loopback=127.0.0.1 verified=0 enabled=0 disabled=0 unknown=0
    local check="$SCRIPT_DIR/lib/webtob_tls.awk" keys=SSLFLAG,SSLNAME,PORT,LISTEN,HOSTNAME,HOSTALIAS,CERTIFICATEFILE,CERTIFICATEKEYFILE
    local -a paths=()
    dir=$(mktemp -d) || return 1
    trap 'rm -rf -- "$dir"' EXIT
    : > "$dir/requested"; : > "$dir/listeners"
    while (( $# )); do
        case "$1" in
            --endpoint)
                (( $# >= 3 )) && [[ "$2" =~ ^[][A-Za-z0-9:.\-]+$ && "$3" =~ ^[0-9]+$ ]] || return 1
                printf '%s\t%s\n' "$2" "$3" >> "$dir/requested"; shift 3 ;;
            --ca-file) (( $# >= 2 )) && [[ -f "$2" && -r "$2" && ! -L "$2" ]] || return 1; ca=$2; shift 2 ;;
            --loopback) (( $# >= 2 )) || return 1; loopback=$2; shift 2 ;;
            --*) return 1 ;;
            *) paths+=("$1"); shift ;;
        esac
    done
    # Validate canonical loopback independently of the supplied certificate hostname.
    case "$loopback" in
        ::1|0:0:0:0:0:0:0:1) loopback=::1 ;;
        127.*) [[ "$loopback" =~ ^127\.[0-9.]+$ ]] || return 1
               printf '%s\t1\n' "$loopback" | LC_ALL=C awk -v mode=endpoints -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" >/dev/null || return 1 ;;
        *) return 1 ;;
    esac
    for path in "${paths[@]}"; do
        if ! webtob_snapshot "$path" "$dir/config"; then echo unknown >> "$dir/listeners"; continue; fi
        format=$(webtob_format "$path" "$dir/config")
        case "$format" in
            text)
                if ! LC_ALL=C awk -v keys="$keys" -f "$SCRIPT_DIR/lib/webtob_text.awk" "$dir/config" > "$dir/entries"; then
                    echo unknown >> "$dir/listeners"; continue
                fi ;;
            json|yaml) cp -- "$dir/config" "$dir/entries" ;;
            *) echo unknown >> "$dir/listeners"; continue ;;
        esac
        if LC_ALL=C awk -v mode="$format" -v loopback="$loopback" -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" "$dir/entries" > "$dir/one"; then
            cat "$dir/one" >> "$dir/listeners"
        else echo unknown >> "$dir/listeners"; fi
    done
    read -r enabled disabled unknown <<< "$(awk '$1=="tls" || $1=="unbound" {e++} $1=="plain"{d++} $1=="unknown"{u++} END{print e+0,d+0,u+0}' "$dir/listeners")"
    if [[ -s "$dir/requested" ]]; then
        if LC_ALL=C awk -v mode=endpoints -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" "$dir/requested" > "$dir/endpoints" &&
           LC_ALL=C awk -F '\t' '
                FILENAME==ARGV[1] { if ($1=="tls") { if ($2=="*") { if (ports[$3]++) exit 1 } else need[$2,$3]++ } else if ($1=="unbound") exit 1; next }
                { if (need[$1,$2]>0) need[$1,$2]--; else ports[$2]-- }
                END { for (k in need) if (need[k]) exit 1; for (k in ports) if (ports[k]) exit 1 }
           ' "$dir/listeners" "$dir/endpoints"; then
            while IFS=$'\t' read -r host port; do
                if webtob_tls_handshake "$host" "$port" "$loopback" "$ca" "$dir/handshake"; then (( verified+=1 ))
                else (( unknown+=1 )); break; fi
            done < "$dir/endpoints"
        else (( unknown+=1 )); fi
    fi
    # A host served only without TLS keeps the result from being confirmed.
    local uncovered
    uncovered=$(awk '$1=="tls"{t[$2]=1} $1=="plainhost"{p[$2]=1} END{if (!("*" in t)) for (h in p) if (!(h in t)) n++; print n+0}' "$dir/listeners")
    local verdict=MANUAL
    if (( disabled && !enabled && !unknown && !verified )); then verdict=VULNERABLE
    elif (( enabled && enabled==verified && !unknown && !uncovered )); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "$enabled" "$disabled" "$verified" "$unknown"
)
