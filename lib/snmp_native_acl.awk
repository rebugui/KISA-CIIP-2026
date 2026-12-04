# Count source and access declarations without disclosing their contents.
/^[[:space:]]*#/ { next }
{
    directive=tolower($1)
    if (dialect == "hpux") {
        if (tolower($0) !~ /^[[:space:]]*(get|set)-community-name[[:space:]]*:/) next
        line=$0
        sub(/^[^:]*:[[:space:]]*/, "", line)
        n=split(line, parts, /[[:space:]]+/)
        if (parts[1] == "" || parts[1] ~ /^#/) { unknown++; next }
        restricted=unparsed=0
        for (i=2; i<=n && parts[i] !~ /^#/; i++) {
            if (tolower(parts[i]) !~ /^ip:/) continue
            source=parts[i]
            sub(/^[^:]*:/, "", source)
            if (source == "") source=parts[++i]
            if (source == "" || tolower(source) ~ /^view:/ || source ~ /^#/) break
            for (; i<=n && source !~ /^(#|[[:alpha:]]+:)/; source=parts[++i]) {
                if (source == "0.0.0.0") { restricted=unparsed=0; break }
                if (source ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/) restricted=1
                else unparsed=1
            }
            break
        }
        if (unparsed) unknown++
        else if (restricted) explicit++
        else broad++
        next
    }
    if (directive ~ /^(view|vacm_view)$/) views++
    if (directive == "vacm_access") access++
    if (directive != "community") next
    if (dialect == "aixv1" && tolower($5) == "none") next
    source=(dialect == "aixv3" ? $5 : $3)
    mask=(dialect == "aixv3" ? $6 : $4)
    if ((source == "0.0.0.0" && mask == "0.0.0.0") || (source == "::" && (mask == "0" || mask == "::"))) broad++
    else if (source == "" || source == "-" || mask == "" || mask == "-") unknown++
    else explicit++
}
END { print broad+0, explicit+0, unknown+0, views+0, access+0 }
