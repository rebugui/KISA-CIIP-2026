#!/bin/bash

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
    openssl s_client -connect "$loopback:$port" "${flags[@]}" \
        </dev/null > "$out" 2>&1 || rc=$?
    if declare -F command_raw >/dev/null; then
        shown="openssl s_client -connect $(command_quote "$loopback:$port")"
        for arg in "${flags[@]}"; do shown+=" $(command_quote "$arg")"; done
        command_raw "$shown < /dev/null > $(command_quote "$out") 2>&1" /dev/null "$rc"
    fi
    (( rc == 0 )) && LC_ALL=C grep -Eq '^[[:space:]]*Verify return code: 0 \(ok\)' "$out"
)

webtob_tls_inspect() (
    local details=""
    umask 077
    local dir path format host port ca="" loopback=127.0.0.1 verified=0 enabled=0 disabled=0 unknown=0
    local check="$SCRIPT_DIR/lib/webtob_tls.awk" keys=SSLFLAG,SSLNAME,PORT,LISTEN,HOSTNAME,HOSTALIAS,CERTIFICATEFILE,CERTIFICATEKEYFILE
    local -a paths=()
    dir=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$dir")" EXIT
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
               printf '%s\t1\n' "$loopback" | LC_ALL=C awk -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" mode=endpoints - >/dev/null || return 1 ;;
        *) return 1 ;;
    esac
    for path in "${paths[@]}"; do
        if ! webtob_snapshot "$path" "$dir/config"; then
            echo unknown >> "$dir/listeners"; webtob_input_note "$path" ""; continue
        fi
        format=$(webtob_format "$path" "$dir/config")
        case "$format" in
            text)
                if ! webtob_text "$keys" "" "$dir/config" > "$dir/entries"; then
                    echo unknown >> "$dir/listeners"; webtob_input_note "$path" "설정 해석 불가"; continue
                fi ;;
            json|yaml) cp -- "$dir/config" "$dir/entries" ;;
            *) echo unknown >> "$dir/listeners"; webtob_input_note "$path" "설정 형식 확인 불가"; continue ;;
        esac
        if LC_ALL=C CIIP_WEBTOB_LOOPBACK="$loopback" awk -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" "mode=$format" "$dir/entries" > "$dir/one"; then
            cat "$dir/one" >> "$dir/listeners"
            webtob_input_note "$path" "TLS 설정 확인 대상"
        else
            echo unknown >> "$dir/listeners"; webtob_input_note "$path" "TLS 설정 해석 불가"
        fi
    done
    read -r enabled disabled unknown <<< "$(awk '$1=="tls" || $1=="unbound" {e++} $1=="plain" || $1=="local"{d++} $1=="unknown"{u++} END{print e+0,d+0,u+0}' "$dir/listeners")"
    if [[ -s "$dir/requested" ]]; then
        if LC_ALL=C awk -f "$SCRIPT_DIR/lib/webtob_structure.awk" -f "$check" mode=endpoints "$dir/requested" > "$dir/endpoints" &&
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
    if (( disabled && !enabled && !unknown && !verified )); then
        if grep -q '^plain$' "$dir/listeners"; then verdict=VULNERABLE; fi
    elif (( enabled && !unknown && !uncovered )); then
        # Every plain listener must send its requests to HTTPS, whether or not TLS was tested.
        if (( !disabled )); then verdict=GOOD
        elif (( ${#paths[@]} == 1 )); then
            CIIP_WEBTOB_CONFIG="${paths[0]}"
            webtob_host_setting redirect
            [[ "$host_verdict" != GOOD ]] || verdict=GOOD
            details+="$host_details"
        fi
    fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$enabled" "$disabled" "$verified" "$unknown" "$details"
)
