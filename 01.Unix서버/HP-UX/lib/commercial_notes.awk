# 해당 설정 줄을 고르고, 고른 줄은 원문 그대로 출력한다.
{
    s=tolower($0)
    sub(/^[[:space:]]*/, "", s)
}
pick=="user" {
    if ($0 ~ /^[[:space:]]*[^*#[:space:]:=]+:/) { section=$1; sub(/:.*/, "", section) }
    if (s ~ pattern && (sectionFilter=="" || section ~ sectionFilter)) print section ": " $0
    next
}
pick=="accounts" {
    split($0,a,":")
    if (pattern=="blocked" && (a[1] !~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ || a[7] !~ /^\/(bin\/false|usr\/bin\/false|sbin\/nologin|usr\/sbin\/nologin|dev\/null)$/)) next
    if (pattern=="ftp" && a[1] !~ /^(ftp|anonymous)$/) next
    if (pattern=="five" && NR>5) next
    print
    next
}
pick=="group" { print; next }
pick=="near" {
    if (s ~ pattern) {
        if (NR>1 && last<NR-1) print prev
        until=NR+1
    }
    if (NR<=until) {print $0;last=NR}
    prev=$0
    next
}
pick=="banner" {
    if (s ~ pattern) until=NR+10
    if (NR<=until) print $0
    next
}
pick=="limit" {
    if (s ~ /^<limit[[:space:]]+login[[:space:]]*>/) inside=1
    if (inside || s ~ pattern) print $0
    if (s ~ /^<\/limit>/) inside=0
    next
}
pick=="line" && s ~ pattern { print $0 }
pick=="profile" { print }
pick=="mounts" {
    if (src=="recorded") {
        if (/^[$] /) { active=($0 ~ /^[$] (LC_ALL=C mount|cat .*\/mnttab)$/); next }
        if (!NF) active=0
        if (!active) next
    }
    if (!NF || $1 ~ /^(#|node$|---)/) next
    device=$1; path=$2; kind=$3
    if (platform=="AIX" && $3 ~ /^\// && NF>=4) {
        device=$1 ":" $2; path=$3; kind=$4
    }
    if (path !~ /^\// || kind=="") { malformed=1; next }
    available=1
    if (kind ~ /^(nfs[234]?|nfs4[.].*|cifs|smbfs|smbc|smb3|ncpfs|afs|glusterfs|fuse[.]glusterfs|ceph|lustre|gpfs|9p|davfs|stnfs|cachefs|cachefs3|nfsdyn|sshfs|fuse[.]sshfs|autofs)$/) {
        if (!listed[path,kind,device]++) print path " (" kind ", " device ")"
    }
}
END { if (pick=="mounts" && (!available || malformed)) exit 2 }
