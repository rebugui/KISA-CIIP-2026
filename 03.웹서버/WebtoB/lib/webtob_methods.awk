# Compute WebtoB 5 request-method evidence for each active NODE/VHOST.
BEGIN {
    count=split("GET POST HEAD OPTIONS PUT DELETE TRACE PATCH CONNECT PROPFIND PROPPATCH COPY MOVE MKCOL LOCK UNLOCK",list," ")
    for(i=1;i<=count;i++) { known[list[i]]=1; if(i>=10) dav[list[i]]=1 }
}
function classify(setting,complement,   pieces,allow,deny,n,i,k,neg,total,writing,davenabled) {
    n=split(toupper(setting),pieces,",")
    for (i=1;i<=n;i++) {
        k=pieces[i]; gsub(/^[[:space:]]+|[[:space:]]+$/,"",k); neg=sub(/^-/,"",k)
        if (!(k in known) || (complement && neg)) return "INVALID"
        if (neg || complement) deny[k]=1; else allow[k]=1
    }
    for (k in known) {
        if (complement && !(k in deny)) allow[k]=1
        if (k in allow && k in deny) return "INVALID"
        if (!(k in allow)) continue
        total++; if (k in dav) davenabled=1; if (k=="PUT" || k=="DELETE") writing=1
    }
    return davenabled?"ENABLED":writing || (!total && !complement)?"UNKNOWN":"DISABLED"
}
$1=="NODE" && $3=="@" {nodes[$2]=1}
($1=="NODE" || $1=="VHOST") && $3=="METHOD" { settings[$1 SUBSEP $2]=$4 }
$1=="ACCESS" && $3=="@" {if (policies[$2]++) exit 1}
$1=="ACCESS" && $3=="METHOD" {methods[$2]=$4}
$1=="ACCESS" && $3=="METHODEXCEPT" {exclusions[$2]=$4}
$1 ~ /^(URI|EXT|DIRECTORY|REVERSE_PROXY_GROUP|REVERSE_PROXY)$/ && $3=="ACCESSNAME" {refs[$4]=1; if ($1!="URI" && $1!="EXT") wide_refs=1}
END {
    if (!length(nodes)) exit 1
    for (n in nodes) if (!(("NODE" SUBSEP n) in settings)) settings["NODE" SUBSEP n]="GET,POST,HEAD,OPTIONS"
    for (k in settings) {
        state=classify(settings[k],0)
        if (state=="INVALID") exit 1
        counts[state]++
        if (state=="ENABLED" && index(k,"VHOST" SUBSEP)==1) vhost_enabled=1
        if (state!="DISABLED") unresolved=1
    }
    # A URI-level ACCESS cannot disable DAV enabled for the rest of a NODE/VHOST.
    if (vhost_enabled && !wide_refs) { print "ENABLED"; exit }
    for (n in refs) {
        if (!(n in policies) || ((n in methods)==(n in exclusions))) {print "UNKNOWN"; exit}
        state=(n in methods)?classify(methods[n],0):classify(exclusions[n],1)
        if (state!="DISABLED" || unresolved) {print "UNKNOWN"; exit}
    }
    for (s in counts) for (i=1;i<=counts[s];i++) print s
}
