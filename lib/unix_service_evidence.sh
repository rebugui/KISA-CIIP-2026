#!/bin/bash

count_unix_daemons() {
    LC_ALL=C ps -e -o comm 2>/dev/null | awk -v names="$1" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            gsub(/^\[|\]$/, "", name)
            if (name ~ ("^(" names ")$")) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '
}

read_unix_startup_switch() {
    LC_ALL=C awk -v name="$2" '
        { sub(/#.*/, "") }
        $0 ~ ("^[[:space:]]*(export[[:space:]]+)?" name "=") {
            sub(/^[^=]*=/, "")
            sub(/[[:space:]]+$/, "")
            if ($0 == "0") disabled++
            else if ($0 == "1") enabled++
            else invalid++
        }
        END {
            if (invalid || (enabled && disabled)) print "unknown"
            else if (enabled) print "enabled"
            else if (disabled) print "disabled"
        }
    ' "$1" 2>/dev/null
}

count_unix_service_ports() {
    LC_ALL=C netstat -an 2>/dev/null | awk -v protocol="$1" -v numbers="$2" '
        $1 == "Proto" && $2 == "Recv-Q" { seen=1 }
        $1 == protocol ":" { seen=1; protocol_table=1; next }
        /^[[:space:]]*[[:alpha:]]+:/ { protocol_table=0 }
        function target(address) { return address ~ ("[.:](" numbers ")$") }
        $1 ~ ("^" tolower(protocol) "(4|6)?$") {
            seen=1
            if (target($4) && (protocol == "UDP" || $NF == "LISTEN")) ports++
            next
        }
        protocol_table && target($1) && (protocol == "UDP" || $NF == "LISTEN") { ports++ }
        END { if (!seen) exit 1; print ports+0 }
    '
}
