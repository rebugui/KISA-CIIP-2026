# Count policy results without emitting community values or credentials.
/^[[:space:]]*#/ { next }
{
    directive=tolower($1)
    if (directive ~ /^include(file|dir|search)?$/) {
        unresolved++
        next
    }
    if (directive ~ /^(ro|rw)user$/ ||
        directive ~ /^(createuser|usmuser|usm_user)$/ ||
        (directive ~ /^(group|vacm_group)$/ && tolower($3) == "usm")) {
        unresolved++
        next
    }
    if (dialect == "net" && directive ~ /^(ro|rw)community6?$/) value=$2
    else if (dialect == "net" && directive ~ /^com2sec(6|unix)?$/)
        value=($2 == "-Cn" ? $6 : $4)
    else if (dialect == "aix" && directive == "community") value=$2
    else if (dialect == "hpux" && tolower($0) ~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) {
        value=$0
        sub(/^[^:]*:[[:space:]]*/, "", value)
        sub(/[[:space:]].*$/, "", value)
    } else next

    if (value == "" || value ~ /["\\]/ || value ~ /^#/ || value ~ /[^!-~]/) {
        unresolved++
        next
    }
    checked++
    if (tolower(value) ~ /^(public|private)$/ ||
        value !~ /[A-Za-z]/ || value !~ /[0-9]/ ||
        (value ~ /[^A-Za-z0-9]/ ? length(value) < 8 : length(value) < 10)) weak++
}
END { printf "%d:%d:%d", checked, weak, unresolved }
