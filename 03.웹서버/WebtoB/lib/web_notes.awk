# Text evidence only. Do not interpret matches as effective configuration.
function emit(n) { if(n>0) chosen[n]=1 }
function mark(a,b,  t) {for(t=a;t<=b;t++) emit(t)}
function webtob(  x) {
    if (word~/^\*/) {section=word; head=NR}
    else if ($1!="" && $1!~/[=,#]/ && $2!~/^=/ && $0!~/^[[:blank:]]*#/) entry=NR
    if (item=="05" && low~/cgi/) emit(NR)
    if (item=="06" && low~/upperdirrestrict/) emit(NR)
    if (item=="08" && low~/limitrequestbody/) emit(NR)
    if (item=="10" && (low~/proxy/ || section=="*reverse_proxy")) emit(NR)
    if (item=="11" && low~/docroot/) {emit(head); emit(entry); emit(NR)}
    if (item=="16" && low~/serversignature|servertokens/) emit(NR)
    if (item=="17" && (section=="*alias" || low~/alias/)) emit(NR)
}
function xml(  x) {
    if(item=="01" && low~/<([a-z0-9_-]+:)?role[ >]/) emit(NR)
    if(item=="06" && low~/allowlinking/) mark(NR-2,NR+3)
    if(item=="10" && low~/proxyname|proxyport/) emit(NR)
    if(item=="12" && low~/allowlinking/) emit(NR)
    if(item=="13" && low~/globalnamingresources/) emit(NR)
    if(item=="13" || item=="15") {
        if(low~/<resource[[:space:]>]/ || low~/<resource$/) resource=NR
        if(resource && low~/jdbc|datasource|driverclassname|url[[:space:]]*=/) db=1
        if(resource && low~/>/) {
            if(db) mark(resource,NR)
            resource=db=0
        }
    }
    if(item=="16" && low~/server[[:blank:]]*=|errorreportvalve|field-name|field-value/) emit(NR)
    if(item=="23") {
        if(low~/<(realm|credentialhandler)([[:space:]>\/]|$)/) realm=NR
        if(low~/digest[[:blank:]]*=/) emit(NR)
        if(realm && low~/>/) {mark(realm,NR); realm=0}
    }
}
function ssi(  i,n,t,l,k,v,tag,who,impl,patterns,kind) {
    n=split(body,t,"<")
    for(i=1;i<=n;i++){
        l=t[i]; tag=l; sub(/>.*/,"",tag); sub(/[[:space:]].*/,"",tag)
        v=l; sub(/^[^>]*>/,"",v); gsub(/^[[:space:]]+|[[:space:]]+$/,"",v)
        if(tag~/^(filter|servlet)(-mapping)?$/) {kind=tag; sub(/-mapping$/,"",kind); who=impl=patterns=""}
        if(tag==kind "-name") who=v
        if(tag==kind "-class") impl=v
        if(tag=="url-pattern") patterns=patterns " " v
        if(tag=="/" kind && impl~/[.]SSI(Servlet|Filter)$/) enabled[kind,who]=1
        if(tag=="/" kind "-mapping") mapped[kind,who]=mapped[kind,who] patterns
    }
    for(k in mapped) if(k in enabled) {split(k,t,SUBSEP); print t[1],t[2],"url-pattern:" mapped[k]}
}
{
    lines[NR]=$0
    low=tolower(lines[NR]); word=tolower($1)
    if(item=="all") emit(NR)
    else if(product=="WebtoB") webtob()
    else if(product=="Tomcat" || product=="JEUS") {
        if(item=="19") body=body lines[NR] "\n"
        else xml()
    }
    else if(product=="Apache") apache()
    else if(product=="Nginx") nginx()
}
END {
    if(item=="19" && product=="Tomcat") ssi()
    for(i=1;i<=NR;i++) if(i in chosen) print i ": " lines[i]
    if(product=="Apache" && item=="18") print "Dav On:",dav+0
    if(product=="Apache" && item=="19") print "Options Includes:",ssi_count+0
    if(product=="Apache" && item=="21") print "VirtualHost 443:",tls+0
    if(product=="Apache" && item=="22") print "ErrorDocument:",errors+0
}

function apache(  k,b) {
    if(word~/^<\//) {
        if(depth>0) {
            if(selected[depth]) mark(start[depth],NR)
            delete selected[depth]; depth--
        }
        return
    }
    if(word~/^<[a-z]/) {
        depth++; start[depth]=NR; kind[depth]=word
        if(word=="<virtualhost" && low~/:443([[:space:]>]|$)/) {
            if(item=="20") selected[depth]=1
            if(item=="21") {tls++; emit(NR)}
        }
    }
    if(item=="04" && word=="options" && low~/indexes/) {emit(NR); selected[depth]=1}
    if(item=="05" && low~/^[[:space:]#]*loadmodule[[:blank:]]+cgid?_module/) emit(NR)
    if(item=="05" && word=="options" && low~/execcgi/) {emit(start[depth]); emit(NR)}
    if((item=="06" || item=="08" || item=="11") && word=="documentroot") {emit(start[depth]); emit(NR)}
    if(item=="06" && word=="options") {emit(start[depth]); emit(NR)}
    if(item=="08" && word=="limitrequestbody") {selected[depth]=1; emit(NR)}
    if(item=="10" && ((word=="loadmodule" && tolower($2)~/^proxy/) || word~/^proxy/)) emit(NR)
    if(item=="12" && word=="options" && low~/followsymlinks/) {selected[depth]=1; emit(NR)}
    if(item=="16" && word~/^(servertokens|serversignature)$/) {
        emit(NR)
        for(k=depth;k>0;k--) if(kind[k]~/^<(directory|ifmodule|virtualhost)/) selected[k]=1
    }
    if(item=="18" && word=="dav") {emit(NR); selected[depth]=1; if(tolower($2)=="on") dav++}
    if(item=="19" && word=="options" && low~/includes/) {emit(NR); selected[depth]=1; ssi_count++}
    if(item=="21" && word~/^(sslengine|sslcertificate(file|keyfile|chainfile)|sslcacertificatefile)$/) emit(NR)
    if(item=="22" && word=="errordocument") {emit(start[depth]); emit(NR); errors++}
    if(item=="24" && low~/upload/) emit(NR)
    if(item=="26" && word~/^(serverroot|errorlog|customlog|transferlog)$/) emit(NR)
}
# 한 지시문이 여러 줄에 걸칠 수 있다. 경로는 원래 대소문자를 보존한다.
function nginx(   j,c,token,path) {
    for(j=1;j<=length($0);j++) {
        c=substr($0,j,1)
        if(!first && c~/[[:space:]]/) continue
        if(!first) first=NR
        if(c=="\\") {statement=statement substr($0,++j,1); continue}
        if(quote!="") {
            if(c==quote) quote=""
            else statement=statement c
            continue
        }
        if(c=="\"" || c=="\047") {quote=c;continue}
        if(c=="#") break
        if(c=="{") {
            depth++; start[depth]=first; kind[depth]=tolower(statement)
            if(item=="22" && kind[depth]~/location[[:space:]]+=/) selected[depth]=1
            statement=""; first=0; continue
        }
        if(c=="}") {
            if(depth>0){
                if(selected[depth]) mark(start[depth],NR)
                delete selected[depth]; depth--
            }
            statement=""; first=0; continue
        }
        if(c!=";") {statement=statement (c=="\t"?" ":c); continue}
        token=tolower(statement)
        if(item=="includes" && token~/^include[[:space:]]+/) {
            path=statement
            sub(/^[^[:space:]]+[[:space:]]+/,"",path)
            sub(/[[:space:]]+$/,"",path)
            if(path!="") print path
        }
        if((item=="04" && token~/^autoindex /) ||
           (item=="05" && token~/^include .*fastcgi_params/) ||
           (item=="06" && token~/^auth_basic(_user_file)? /) ||
           (item=="08" && token~/^client_max_body_size /) ||
           (item=="10" && token~/^proxy_set_header /) ||
           (item=="11" && token~/^root /) ||
           (item=="12" && token~/^(root|index) / && kind[depth]~/location[[:space:]]+\/[[:space:]]*$/) ||
           (item=="16" && token~/^server_tokens /) ||
           (item=="21" && token~/^return /) ||
           (item=="22" && token~/^error_page /) ||
           (item=="24" && token~/^alias /)) {emit(start[depth]); mark(first,NR)}
        if((item=="17" && token~/^alias /) || (item=="18" && token~/^dav_methods /)) {
            selected[depth]=1; mark(first,NR)
        }
        statement=""; first=0
    }
    if(first) statement=statement " "
}
