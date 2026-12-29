function validport(p) { return p ~ /^[0-9]+$/ && length(p)<=5 && p+0>=1 && p+0<=65535 }
function ip4(s,    a,i) {
    if (split(s,a,".")!=4) return ""
    for (i=1;i<=4;i++) if (a[i]!~/^(0|[1-9][0-9]*)$/ || length(a[i])>3 || a[i]+0>255) return ""
    return s
}
function ip6(s,    halves,left,right,n,m,k,i,pad,out,part,h) {
    if (s !~ /:/ || s !~ /^[0-9A-Fa-f:]+$/ || s ~ /:::/) return ""
    k=split(s,halves,"::"); if (k>2) return ""
    n=split(halves[1],left,":"); m=split(halves[2],right,":")
    pad=8-n-m; if ((k==1 && pad!=0) || (k==2 && pad<1)) return ""
    for (i=1;i<=8;i++) {
        if (i<=n) part=left[i]; else if (i<=n+pad) part="0"; else part=right[i-n-pad]
        if (length(part)>4 || part !~ /^[[:xdigit:]]+$/) return ""
        h=tolower(part); sub(/^0+/,"",h); out=out (i==1?"":":") (h==""?"0":h)
    }
    return out
}
function hostname(s,   a,n,i) {
    if (s ~ /^\[/ && s ~ /\]$/) s=substr(s,2,length(s)-2)
    if (s ~ /:/) return ip6(s)
    sub(/\.$/,"",s)
    if (s ~ /^[0-9.]+$/) return ip4(s)
    if (!length(s) || length(s)>253) return ""
    n=split(s,a,"."); for (i=1;i<=n;i++)
        if (length(a[i])>63 || a[i]!~/^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/) return ""
    return tolower(s)
}
function reset(    k) {
    exposed=0
    for (k in ports) delete ports[k]; for (k in hosts) delete hosts[k]; for (k in binds) delete binds[k]
    external=0; remote=1
}
function portval(s,listen,    a,p,h,splitat) {
    if (listen) {
        if (!match(s,/:[0-9]+$/)) return 0
        splitat=RSTART; p=substr(s,splitat+1); a=substr(s,1,splitat-1)
        h=(a~/^\[.*\]$/ ? ip6(substr(a,2,length(a)-2)) : ip4(a))
        if (!validport(p) || h=="" || binds[h SUBSEP (p+0)]++) return 0
        if (h!=host_ip) external=1
        if (h !~ /^127\./ && h!="0:0:0:0:0:0:0:1") exposed=1
        remote=exposed
    } else { p=s; if (!validport(p) || (p+0 in ports)) return 0 }
    ports[p+0]=1; return 1
}
function emit(flag,    h,p,has_host) {
    # A plain listener bound to this host only may sit behind a TLS front end.
    if (!flag) { print (remote ? "plain" : "local"); return }
    if (external) { print "unbound"; return }
    for (h in hosts) { has_host=1; break }
    if (!has_host) hosts["*"]=1
    for (p in ports) for (h in hosts) print "tls",h,p
}
function textnode(key,   flag,listen,raw,n,a,i,h) {
    reset(); flag=((key SUBSEP "SSLFLAG") in tprop) ? toupper(tprop[key,"SSLFLAG"]) : "N"
    if (flag!="N" && flag!="Y") return 0
    split(key,part,SUBSEP)
    if (flag=="N" && part[1]=="VHOST") {
        raw=tprop[key,"HOSTNAME"] " " tprop[key,"HOSTALIAS"]; gsub(/^[ ,]+|[ ,]+$/,"",raw)
        n=split(raw,a,/[ ,]+/); if (!n) print "plainhost","?"
        for (i=1;i<=n;i++) { h=hostname(a[i]); print "plainhost",(h?h:"?") }
    }
    listen=((key SUBSEP "LISTEN") in tprop)
    raw=listen?tprop[key,"LISTEN"]:(((key SUBSEP "PORT") in tprop)?tprop[key,"PORT"]:(flag=="Y"?443:80))
    n=split(raw,a,","); if (!n) return 0
    for (i=1;i<=n;i++) { gsub(/^ +| +$/,"",a[i]); if (!portval(a[i],listen)) return 0 }
    if (flag=="Y") {
        if (!(tprop[key,"SSLNAME"] in cert)) return 0
        raw=tprop[key,"HOSTNAME"] " " tprop[key,"HOSTALIAS"]; gsub(/^[ ,]+|[ ,]+$/,"",raw)
        n=split(raw,a,/[ ,]+/); for (i=1;i<=n;i++) { h=hostname(a[i]); if (!h) return 0; hosts[h]=1 }
    }
    emit(flag=="Y"); return 1
}
function value(p,k) { return typ[p,k]=="s" ? val[p,k] : "" }
function structured(p,   f,a,listen,j,v,k,ref,h,raw,server,vhosts,hp,hosts_seen,vnames) {
    reset()
    f=p SUBSEP "enable_ssl"; if (f in typ && typ[f]!="b") return 0
    f=val[f]=="true"
    a=p SUBSEP "vhosts"
    if (!f && typ[a]=="[") for (j=1;j<=count[a];j++) {
        hp=a SUBSEP j SUBSEP "host_name"
        if (typ[hp]!="[" || !count[hp]) print "plainhost","?"
        for (k=1;k<=count[hp];k++) { h=hostname(val[hp,k]); print "plainhost",(h?h:"?") }
    }
    listen=((p SUBSEP "listen_address") in typ); a=p SUBSEP (listen?"listen_address":"port")
    if (!(a in typ)) ports[f?443:80]=1
    else {
        if (typ[a]!="[" || !count[a]) return 0
        for (j=1;j<=count[a];j++) if (typ[a,j]!=(listen?"s":"n") || !portval(val[a,j],listen)) return 0
    }
    if (f) {
        a=p SUBSEP "ssl_name"; if (typ[a]!="[" || !count[a]) return 0
        for (j=1;j<=count[a];j++) if (typ[a,j]!="s" || !(val[a,j] in cert)) return 0
        a=p SUBSEP "vhosts"; if (a in typ && typ[a]!="[") return 0
        for (j=1;j<=count[a];j++) {
            v=a SUBSEP j; raw=value(v,"name"); if (raw!~/[^[:space:]]/ || vnames[raw]++) return 0
            hp=v SUBSEP "host_name"; if (typ[hp]!="[" || !count[hp]) return 0
            for (k=1;k<=count[hp];k++) { h=hostname(val[hp,k]); if (typ[hp,k]!="s" || !h || hosts[h]++) return 0 }
        }
    }
    emit(f); return 1
}
function webtob_emit(    c,i,p,name,s) {
    if ((SUBSEP "ssl") in typ && typ[SUBSEP "ssl"]!="{") fail()
    c=SUBSEP "ssl" SUBSEP "ssl_configs"
    if (c in typ && typ[c]!="[") fail()
    for (i=1;i<=count[c];i++) {
        p=c SUBSEP i; name=value(p,"name"); if (!name || certseen[name]++) fail()
        if ((value(p,"certificate_file") && value(p,"certificate_key_file")) ||
            (value(p,"webtob_certificate_file") && value(p,"webtob_certificate_key_file"))) cert[name]=1
    }
    s=SUBSEP "server" SUBSEP "http" SUBSEP "http_servers"; if (typ[s]!="[" || !count[s]) fail()
    for (i=1;i<=count[s];i++) seenname[value(s SUBSEP i,"name")]++
    for (i=1;i<=count[s];i++) {
        p=s SUBSEP i; name=value(p,"name")
        if (name!~/[^[:space:]]/ || seenname[name]!=1 || !structured(p)) print "unknown"
    }
}
BEGIN {
    if (loopback=="") loopback=ENVIRON["CIIP_WEBTOB_LOOPBACK"]
    FS=OFS="\t"; pos=1; host_ip=hostname(loopback)
}
mode=="text" {
    key=$1 SUBSEP $2
    if ($1=="NODE" || $1=="VHOST" || $1=="SSL") {
        if ($3=="@") { if (node[key]++) fail(); if ($1=="NODE") nodes++ }
        else tprop[key,$3]=$4
    }
    next
}
mode=="endpoints" {
    h=hostname($1)
    if (!h || !validport($2) || eps[h SUBSEP ($2+0)]++) fail()
    print h,$2+0; next
}
END {
    if (bad) exit 1
    if (mode=="text") {
        if (!nodes) fail()
        for (key in node) {
            split(key,part,SUBSEP)
            if (part[1]=="SSL" && tprop[key,"CERTIFICATEFILE"] && tprop[key,"CERTIFICATEKEYFILE"]) cert[part[2]]=1
        }
        for (key in node) { split(key,part,SUBSEP); if (part[1]!="SSL" && !textnode(key)) print "unknown" }
    }
}
