# Consume byte values from od in chunk mode. Decode the payload only after
# validating each size delimiter, chunk terminator, and final empty trailer.
function fail() { invalid=1; exit 1 }
mode=="chunk" {
    for (i=1;i<=NF;i++) {
        b=$i+0
        if (state=="size") {
            if (b==13 && digits) { state="sizeLF"; continue }
            if (!(b>=48 && b<=57 || b>=65 && b<=70 || b>=97 && b<=102)) fail()
            c=index("0123456789abcdef",tolower(sprintf("%c",b)))-1
            if (c<0 || ++digits>16 || (size=size*16+c)>8388608) fail()
        } else if (state=="sizeLF") {
            if (b!=10) fail()
            state=(size?"data":"lastCR")
        } else if (state=="data") {
            printf "%c",b
            if (!--size) state="dataCR"
        } else if (state=="dataCR" || state=="lastCR") {
            if (b!=13) fail()
            state=(state=="dataCR"?"dataLF":"lastLF")
        } else if (state=="dataLF" || state=="lastLF") {
            if (b!=10) fail()
            digits=size=0; state=(state=="lastLF"?"done":"size")
        } else fail()
    }
}
mode=="frame" {
    bytes+=length($0)+1
    sub(/\r$/,"")
    if (NR==1) sub(/^\357\273\277/,"")
    if ($0 ~ /[\001-\010\012-\037\177]/) fail()
    if (!status) {
        if ($0 !~ /^HTTP\/(1\.[01]|[23](\.0)?) [1-5][0-9][0-9]( |$)/) fail()
        status=$2; proxy=(NR==1 && tolower($0) ~ /^http\/1\.[01] 200 connection established[ \t]*$/)
        cl=te=ce=0; content="-"; coding="identity"; framing="identity"; ambiguous=0
    } else if (length($0)) {
        k=index($0,":"); name=tolower(substr($0,1,k-1))
        if (!k || name !~ /^[a-z0-9!#$%&\047*+.^_`|~-]+$/) fail()
        v=tolower(substr($0,k+1)); gsub(/^[ \t]+|[ \t]+$/,"",v)
        if (name=="content-length") {
            if (++cl!=1 || v !~ /^[0-9]+$/) ambiguous=1
            sub(/^0+/,"",v); content=(v==""?"0":v)
        } else if (name=="transfer-encoding") {
            if (++te!=1 || v!="chunked") ambiguous=1
            framing=v
        } else if (name=="content-encoding") {
            if (++ce!=1 || (v!="identity" && v!="gzip")) ambiguous=1
            coding=v
        }
    } else if (proxy || (status ~ /^1/ && status!="101")) {
        if (!proxy && (te || cl)) fail()
        status=""
    } else {
        if (status!=expected) fail()
        print bytes,(ambiguous || (cl && te) ? "invalid":"valid"),content,framing,coding
        finished=1; exit
    }
}
# Match the built-in error template across line breaks without retaining the
# full response. Only the title and the current token need to survive a line.
function builtin_line(text,    token) {
    while (html_stage && html_stage<=8) {
        if (html_stage>1 && html_stage!=3) sub(/^[[:space:]]+/,"",text)
        if (!length(text)) return
        if (html_stage==3) {
            if (!match(text,/^[45][0-9][0-9] [^<\n]+<\/title><\/head>/)) { html_stage=0; return }
            token=substr(text,1,RLENGTH); title=substr(token,1,length(token)-15)
            if (length(title)>104) { html_stage=0; return }
        } else {
            token=html[html_stage]
            if (html_stage==5) token="<center><h1>" title "</h1></center>"
            if (substr(text,1,length(token))!=token) { html_stage=0; return }
        }
        text=substr(text,length(token)+1); html_stage++
    }
    if (html_stage==9) leak=1
}
mode=="leak" {
    line=tolower($0)
    if (line ~ /(^|[^a-z0-9_])(jeus|webtob|nginx|apache( tomcat)?|microsoft-iis)[\/ v]+[0-9]+(\.[0-9]+)*([^a-z0-9_]|$)|(^|[^a-z0-9_])(java|javax|jakarta|jeus)\.[a-z0-9_.]+(exception|error)([^a-z0-9_]|$)|(^|[^a-z0-9_])at [a-z0-9_.$]+\([a-z0-9_.$]+\.java:[0-9]+\)|(^|[^a-z0-9_])traceback \(most recent call last\):/) leak=1
    if (index($0,"<h1>An error occurred.</h1>")) stock1=1
    if (index($0,"Sorry, the page you are looking for is currently unavailable.")) stock2=1
    if (index($0,"<em>Faithfully yours, nginx.</em>")) stock3=1
    if (html_stage && html_stage!=9) builtin_line($0 "\n")
}
BEGIN {
    state="size"; html_stage=1; html[1]="<html>"; html[2]="<head><title>"
    html[4]="<body>"; html[6]="<hr><center>nginx</center>"; html[7]="</body>"; html[8]="</html>"
}
END {
    if (invalid || (mode=="chunk" && state!="done") || (mode=="frame" && !finished)) exit 1
    if (mode=="leak") {
        if (leak || (stock1 && stock2 && stock3)) print "yes"
        else print "no"
    }
}
