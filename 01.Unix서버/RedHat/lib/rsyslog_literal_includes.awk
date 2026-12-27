# Emit only literal include edges. Unknown syntax remains explicitly incomplete.
function unknown() { if(emitted++<=256)print "U\tinclude 문법·표현식 또는 크기 상한 확인 필요" }
function edge(mode,file) { if(emitted>=256) { unknown();exit };emitted++;print "I\t" mode "\t" file }
function trim(s) { sub(/^[ \t\r\n]+/, "", s); sub(/[ \t\r\n]+$/, "", s); return s }
function clean(s,    i,c,q,out) {
    q=""; out=""
    for(i=1;i<=length(s);i++) {
        c=substr(s,i,1)
        if(c=="\\") { out=out c; i++; out=out substr(s,i,1); continue }
        if(q!="") { if(c==q)q=""; out=out c; continue }
        if(c=="#")break
        if(c=="\"" || c==sprintf("%c",39))q=c
        out=out c
    }
    if(q!="")badquote=1
    return trim(out)
}
function parse(s,    key,val,q,n,file,mode,seenfile,seenmode) {
    s=trim(s); sub(/^[^(]*\(/,"",s)
    if(s !~ /\)[ \t]*$/) { unknown(); return }
    sub(/\)[ \t]*$/,"",s); s=trim(s); mode="required"
    if(s ~ /[`\\]/) { unknown(); return }
    while(s!="") {
        if(!match(s,/^[a-zA-Z]+[ \t]*=[ \t]*/)) { unknown(); return }
        key=tolower(substr(s,1,RLENGTH));sub(/[ \t]*=.*/,"",key);s=substr(s,RLENGTH+1)
        q=substr(s,1,1)
        if(q!="\"" && q!=sprintf("%c",39)) { unknown(); return }
        s=substr(s,2);n=index(s,q)
        if(!n) { unknown(); return }
        val=substr(s,1,n-1);s=trim(substr(s,n+1))
        if(key=="file" && !seenfile) { file=val;seenfile=1 }
        else if(key=="mode" && !seenmode) { mode=val;seenmode=1 }
        else { unknown(); return }
    }
    if(!seenfile || file !~ /^\// || file ~ /[\t\r\n]/ || (mode!="required" && mode!="optional" && mode!="abort-if-missing")) { unknown(); return }
    edge(mode,file)
}
{
    if(NR>10000 || length($0)>16384) {unknown();exit}
    badquote=0;line=clean($0);lower=tolower(line)
    if(badquote) { unknown(); buffer=""; next }
    if(buffer!="") {
        buffer=buffer " " line
        if(line ~ /\)[ \t]*$/) { parse(buffer);buffer="" }
        next
    }
    if(lower ~ /^\$includeconfig[ \t]+/) {
        sub(/^[^ \t]+[ \t]+/,"",line)
        if(line !~ /^\// || line ~ /[ \t`\\"\047]/)unknown()
        else edge("legacy",line)
    } else if(lower ~ /^include[ \t]*\(/) {
        if(line ~ /\)[ \t]*$/)parse(line)
        else buffer=line
    } else if(lower ~ /include[ \t]*\(|\$includeconfig/)unknown()
}
END { if(buffer!="")unknown() }
