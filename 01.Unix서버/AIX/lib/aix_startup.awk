# inittab과 셸 스크립트에서 데몬을 시작하는 줄을 찾는다. 사용법은 aix_startup.sh에 있다.
function base(word) { sub(/^.*\//, "", word); return word }
# 명령 하나가 해당 데몬을 시작하는지 본다. 검사([)나 stopsrc, echo는 세지 않는다.
function starts(text,    word, count, i, name, value) {
    count=split(text, word, /[[:space:]]+/)
    i=1
    while (i <= count && (word[i] == "" || word[i] ~ /^(if|then|else|elif|do|while|until|!|exec|nohup|[({])$/ ||
           word[i] ~ /^[A-Za-z_][A-Za-z0-9_]*=/)) i++
    if (base(word[i]) == "env") {
        i++
        while (i <= count && (word[i] ~ /^(-i|--|-)$/ || word[i] ~ /^[A-Za-z_][A-Za-z0-9_]*=/)) i++
    }
    if (base(word[i]) ~ /^(sh|ksh|ksh93|bash)$/) {
        i++
        while (i <= count && word[i] ~ /^-/) i++
    }
    if (i > count) return 0
    name=base(word[i])
    if (name ~ ("^(" names ")$")) return 1
    if (name != "start" && name != "startsrc") return 0
    for (i++; i <= count; i++) {
        value=word[i]
        # 셸을 실행하지 않고, 변수로 지정한 서비스는 미확정으로 남긴다.
        if (name == "startsrc" && names != "rc[.]nfs" &&
            ((value ~ /^-[sg]$/ && word[i+1] ~ /[$]/) || value ~ /^-[sg].*[$]/)) return 2
        if (name == "startsrc" && group != "" &&
            ((value == "-g" && word[i+1] == group) || value == "-g" group)) return 1
        if (name == "startsrc") sub(/^-s/, "", value)
        if (base(value) ~ ("^(" names ")$")) return 1
    }
    return 0
}
{
    sub(/\r$/, "")
    first=NR
    shown=$0
    line=$0
    if (kind == "inittab") {
        if (line ~ /^[[:space:]]*[#:]/ || split(line, field, ":") < 4) next
        if (field[3] !~ /^(respawn|wait|once|boot|bootwait|sysinit)$/) next
        sub(/^[^:]*:[^:]*:[^:]*:/, "", line)
    } else {
        while (line !~ /^[[:space:]]*#/ && line ~ /\\$/) {
            sub(/\\$/, " ", line)
            if ((getline more) <= 0) break
            sub(/\r$/, "", more)
            line=line more
            shown=line
        }
    }
    sub(/^[[:space:]]*#.*/, "", line)
    sub(/[[:space:]]#.*/, "", line)
    gsub(/["\047]/, "", line)
    gsub(/[0-9]*>+[[:space:]]*(&[0-9-]|[^[:space:];&|]+)/, " ", line)
    # case의 "start)" 뒤는 새 명령이다.
    gsub(/[)]/, ";", line)
    gsub(/[(]/, " ", line)
    parts=split(line, part, /[;&|]+/)
    for (p=1; p <= parts; p++) {
        state=starts(part[p])
        if (!state) continue
        sub(/^[[:space:]]+/, "", shown)
        sub(/[[:space:]]+$/, "", shown)
        found++
        list=list "\n" (state == 2 ? "?" : "") first "\t" shown
        break
    }
}
END { print (found+0) list }
