# full: every request is sent to HTTPS. port80 and not443: the same, but only while
# the listener uses port 80, or any port other than 443. partial: some are. none: no HTTPS redirect rule.
{ gsub(/"/,""); sub(/\r$/,""); sub(/^[ \t]+/,"") }
/^#/ || !NF { next }
tolower($1)=="rewriteengine" { if (tolower($2)=="off") off=1; next }
tolower($1)=="rewritecond" {
    test=tolower($2 " " $3)
    if (test ~ /^%\{server_port\} (=?80|\^80\$)$/) port="port80"
    else if (test ~ /^%\{server_port\} !(=?443|\^443\$)$/) port=(port=="" ? "not443" : port)
    else if (test !~ /^%\{https\} (!=?on|=?off|!\^on\$|\^off\$)$/) other=1
    next
}
tolower($1)=="rewriterule" {
    all=($2 ~ /^\^?(\/\??)?(\.\*|\(\.\*\))?\$?$/ && $2 !~ /^\^?(\/\??)?\$$/)
    if ($3 ~ /^[Hh][Tt][Tt][Pp][Ss]:\/\// && $4 ~ /^\[([^]]*,)?[Rr](edirect)?(=30[12378])?(,[^]]*)?\]$/) {
        if (!all || other || before) some=1
        # A later rule only matters while the earlier ones leave some requests.
        else if (port=="") full="full"
        else if (full=="" || (full=="port80" && port=="not443")) full=port
    } else if (full!="full") before=1
    other=0; port=""; next
}
{ if (full!="full") before=1 }
END { print (off?"none":full?full:some?"partial":"none") }
