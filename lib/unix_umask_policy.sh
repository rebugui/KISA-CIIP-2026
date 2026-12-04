# Read startup settings as text. Never source a file being audited.
unix_umask_candidates() {
    LC_ALL=C awk -v login_defaults="$2" '
        /^[[:space:]]*#/ { next }
        {
            sub(/[[:space:]]+#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        login_defaults {
            if ($0 ~ /^UMASK[[:space:]]*=/) {
                sub(/^UMASK[[:space:]]*=[[:space:]]*/, "")
                if ($0 ~ /^[0-7]+$/) print
                else print "unknown"
            }
            next
        }
        /(^|[^[:alnum:]_])umask([^[:alnum:]_]|$)/ {
            found = 1
            if ($0 ~ /^umask[[:space:]]+[0-7]+$/) print $2
            else print "unknown"
        }
        /(^|[[:space:];])(if|for|while|until|case|select|function)([[:space:];]|$)|[{}()]|<<|\\$/ {
            complex = 1
        }
        END { if (found && complex) print "unknown" }
    ' "$1"
}
