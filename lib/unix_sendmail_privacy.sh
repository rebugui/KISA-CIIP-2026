#!/bin/bash

read_sendmail_privacy_policy() {
    LC_ALL=C awk -v purpose="$2" '
        function inspect(    value, options, count, i, qrun, expn, vrfy, current) {
            if (!collect) return
            value = tolower(line)
            if (value ~ /[^a-z0-9,[:space:]]/) {
                uncertain++
                return
            }
            count = split(value, options, /[,[:space:]]+/)
            for (i=1; i<=count; i++) {
                if (options[i] == "restrictqrun") qrun=1
                if (options[i] == "noexpn" || options[i] == "goaway") expn=1
                if (options[i] == "novrfy" || options[i] == "goaway") vrfy=1
            }
            if (purpose == "queue") current = qrun ? "restricted" : "open"
            else current = sprintf("noexpn=%d, novrfy=%d", expn, vrfy)
            if (state != "" && state != current) uncertain++
            state = current
        }
        /^[[:space:]]/ && collect { line = line " " $0; next }
        {
            inspect()
            collect = 0
            if (substr($0, 1, 1) == "O" && tolower($0) ~ /^o[[:space:]]+privacyoptions[[:space:]]*=/) {
                line = $0
                sub(/^[^=]*=/, "", line)
                collect = 1
            } else if ($0 ~ /^Op/) {
                line = substr($0, 3)
                collect = 1
            } else if (tolower($0) ~ /^[[:space:]]*o[[:space:]]+privacyoptions([[:space:]]|=|$)/) {
                uncertain++
            }
        }
        END {
            inspect()
            if (uncertain) print "unknown"
            else if (state != "") print state
            else if (purpose == "queue") print "open"
            else print "noexpn=0, novrfy=0"
        }
    ' "$1" 2>/dev/null
}
