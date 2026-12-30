# Judge one setting for the NODE and every VHOST of a parsed http.m (webtob_text.awk rows).
# scope: tokens, errors or redirect. A scope that inherits from its NODE is not assumed.
function label(k,   a) { split(k,a,SUBSEP); return a[1] " " a[2] }
# A real backslash is doubled, so "\\?" can only mean a control character.
function clean(v) { gsub(/\\/,"&&",v); gsub(/\t/,"\\t",v); gsub(/[[:cntrl:]]/,"\\?",v); return v }
function lacks(k, codes,   a,n,i,name,found,miss,m,c,status) {
    extra=""
    n=split(prop[k,"ERRORDOCUMENT"],a,/[ ,]+/)
    for (i=1;i<=n;i++) {
        name=a[i]; if (name=="") continue
        if (!((name,"STATUS") in page) || page[name,"URL"]=="") continue
        status=page[name,"STATUS"]
        if (status!="" && !(status in found) && !index(" " codes " "," " status " "))
            extra=extra (extra==""?"":", ") clean(status) " " clean(page[name,"URL"])
        found[status]=page[name,"URL"]
    }
    m=split(codes,c," ")
    for (i=1;i<=m;i++) {
        if (c[i] in found) shown=shown (shown==""?"":", ") c[i] " " clean(found[c[i]])
        else miss=miss (miss==""?"":", ") c[i]
    }
    return miss
}
BEGIN { FS="\t"; scope=ENVIRON["CIIP_WEBTOB_SCOPE"]; codes=ENVIRON["CIIP_WEBTOB_CODES"]; states=ENVIRON["CIIP_WEBTOB_STATES"] }
$1=="ERRORDOCUMENT" { if ($3!="@") page[$2,$3]=$4; next }
$1=="NODE" || $1=="VHOST" {
    k=$1 SUBSEP $2
    if ($3=="@") { if ($1=="NODE") nodes++; order[++n]=k } else prop[k,$3]=$4
}
END {
    if (!nodes) exit 1
    # name=state pairs from the rewrite files, in the order the files were read.
    m=split(states,pair,"\n")
    for (i=1;i<=m;i++) { at=index(pair[i],"="); if (at) state[substr(pair[i],at+1)]=substr(pair[i],1,at-1) }
    for (i=1;i<=n;i++) {
        k=order[i]
        if (scope=="tokens") {
            value=prop[k,"SERVERTOKENS"]; low=tolower(value); sub(/\[.*/,"",low)
            if (value=="") { good++; line="미지정 (가이드의 기본값 off)" }
            else {
                line=clean(value)
                if (low ~ /^(off|prod|productonly)$/) good++
                else if (low ~ /^(min|minimal|minor|major|os|full)$/) bad++
                else unknown++
            }
            print "- " label(k) ": ServerTokens " line
        } else if (scope=="errors") {
            shown=""; miss=lacks(k,codes)
            if (miss=="") good++
            else if (shown=="" && prop[k,"ERRORDOCUMENT"]=="") none++
            else unknown++
            pages=shown (shown!="" && extra!=""?", ":"") extra
            print "- " label(k) ": 오류 페이지 " (pages==""?"없음":pages) (miss==""?"":", 미지정 " miss)
        } else {
            flag=toupper(prop[k,"SSLFLAG"]); use=toupper(prop[k,"URLREWRITE"])
            if (flag !~ /^[YN]?$/ || use !~ /^[YN]?$/) {
                unknown++; print "- " label(k) ": SSLFLAG=" clean(prop[k,"SSLFLAG"]) ", URLRewrite=" clean(prop[k,"URLREWRITE"]) " 해석 불가"
                continue
            }
            if (flag=="Y") { print "- " label(k) ": HTTPS"; continue }
            # A listener bound to this host only may sit behind a TLS front end.
            listen=prop[k,"LISTEN"]; if (listen=="") listen=prop[k,"PORT"]; if (listen=="") listen="80"
            gsub(/[ \t]/,"",listen); m=split(listen,a,","); outside=other80=on443=0
            for (j=1;j<=m;j++) {
                if (a[j] !~ /^(127\.[0-9.]+|\[::1\]):[0-9]+$/) outside=1
                if (a[j] !~ /(^|:)80$/) other80=1
                if (a[j] ~ /(^|:)443$/) on443=1
            }
            value=(use=="Y" ? prop[k,"URLREWRITECONFIG"] : "")
            if (value=="") {
                if (use=="Y") { unknown++; line="URLRewriteConfig 미지정" }
                else if (!outside) { unknown++; line="HTTPS 전환 없음, 루프백 수신이라 앞단 TLS 확인 필요" }
                else { none++; line="HTTPS 전환 없음" }
            } else if (state[value]=="full" || (state[value]=="port80" && !other80) ||
                       (state[value]=="not443" && !on443)) { good++; line="모든 요청을 HTTPS로 전환 (" clean(value) ")" }
            else if (state[value]=="none" && !outside) { unknown++; line="HTTPS 전환 규칙 없음, 루프백 수신이라 앞단 TLS 확인 필요 (" clean(value) ")" }
            else if (state[value]=="none") { none++; line="HTTPS 전환 규칙 없음 (" clean(value) ")" }
            else { unknown++; line=(state[value] ~ /^(partial|port80|not443)$/ ? "일부 또는 조건부 전환" : "전환 설정 파일 확인 불가") " (" clean(value) ")" }
            print "- " label(k) ": " line
        }
    }
    # Applications behind WebtoB may answer for a host that sets nothing itself.
    verdict="MANUAL"
    if (bad) verdict="VULNERABLE"
    else if (none && !good && !unknown) verdict="VULNERABLE"
    else if (good && !none && !unknown) verdict="GOOD"
    print "result\t" verdict
}
