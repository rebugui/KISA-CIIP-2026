#!/bin/bash
# 기존 양호 판정에서만 정책 행에 도달하지 않는 경로를 확인한다.
review_pam_policy() {
    local stack=$1 file finding
    [[ "$diagnosis_result" == GOOD ]] || return 0
    shift
    for file in "$@"; do
        # pam_rows처럼 주석과 이음을 처리하되 원본 시작 줄 번호를 보존한다.
        if ! finding=$(command_exec awk -v stack="$stack" '
            # 옵션을 뺀 모든 조건이 허용된 세 단어 조합이어야 한다.
            function ordinary(args,    a,n,j,op,v,low,excluded) {
                n=split(args,a," ")
                if (!n || n%3) return 0
                low=1
                for (j=1; j<=n; j+=3) {
                    op=a[j+1]; v=a[j+2]
                    if (a[j]=="user" && op ~ /^(!=|notin|notingroup)$/) continue
                    if (a[j]!="uid" || v !~ /^[0-9]+$/) return 0
                    if (op=="ne" || op=="!=") { excluded[sprintf("%.0f",v)]=1; continue }
                    if (op=="gt" || op==">") v++
                    else if (op!="ge" && op!=">=") return 0
                    if (v+0 > low) low=v+0
                }
                # 여러 조건의 하한과 제외값을 함께 만족하는 Linux UID가 있는지 본다.
                while (low < 4294967295 && (sprintf("%.0f",low) in excluded)) low++
                return n==3 || low < 4294967295
            }
            {
                if (held == "") start=NR
                sub(/#.*/, "")
                if (sub(/\\[[:space:]]*$/, " ")) { held=held $0; next }
                $0=held $0
                held=""
                sub(/^-/, "", $1)
                if (tolower($1) != stack) next
                ctl=tolower($2)
                i=3
                while (ctl ~ /^\[/ && ctl !~ /\]$/ && i<=NF) ctl=ctl " " tolower($(i++))
                permit_done=(ctl ~ /(\[| )success=done( |\])/)
                finish=(ctl=="sufficient")
                if (ctl ~ /^\[.*\]$/) {
                    sub(/^\[ +/, "[", ctl)
                    sub(/ +\]$/, "]", ctl)
                    gsub(/ *= */, "=", ctl)
                    if (ctl=="[default=ignore success=1]") ctl="[success=1 default=ignore]"
                    if (ctl ~ /(\[| )success=done( |\])/) {
                        # sufficient의 표준 확장형에서 갱신 처리 속성 하나만 허용한다.
                        actions=" " substr(ctl,2,length(ctl)-2) " "
                        sub(/ new_authtok_reqd=done /, " ", actions)
                        finish=(actions==" success=done default=ignore " || actions==" default=ignore success=done ")
                    }
                }
                mod=$i
                sub(/^.*\//, "", mod)
                args=""
                for (i++; i<=NF; i++) {
                    if ($i ~ /^(quiet|quiet_fail|quiet_success|debug|audit)$/) continue
                    args=args (args=="" ? "" : " ") $i
                }
                policy=""
                if (stack=="auth" && mod ~ /^pam_(faillock|tally2?)[.]so$/) policy="잠금"
                if (stack=="password") {
                    if (mod ~ /^pam_(pwquality|cracklib)[.]so$/ && ctl ~ /^(required|requisite)$/) policy="복잡성"
                    if (mod=="pam_pwhistory.so" || (mod=="pam_unix.so" && args ~ /(^| )remember=/)) policy="비밀번호 기억"
                }
                if (policy != "") {
                    if (early && !reason) reason=early " " source " 성공 시 " start "행 " policy " 검사 생략 가능"
                    if (jump) skipped[$0]=jump " pam_succeed_if.so 조건에 따라 " start "행 " policy " 검사 생략 가능"
                    else present[$0]=1
                }
                jump=0
                # 기존 pam_permit의 명시적 성공 종료 판정도 유지한다.
                if (mod=="pam_permit.so" && (finish || permit_done)) {
                    early=start; source=mod
                }
                if (mod!="pam_succeed_if.so") next
                if (finish && ordinary(args)) {
                    early=start; source=mod
                }
                if (stack=="password" && ctl=="[success=1 default=ignore]" && args ~ /^user = [^ ]+$/) jump=start
            }
            END {
                if (reason) print reason
                else for (key in skipped) if (!(key in present)) { print skipped[key]; break }
            }
        ' "$file" 2>/dev/null); then
            finding="조회 실패"
        fi
        if [[ -n "$finding" ]]; then
            command_result+=$'\n'"- $file:$finding"
            diagnosis_result=MANUAL
            status=수동진단
            inspection_summary="PAM 처리 순서에 따라 정책이 적용되지 않을 수 있습니다. 설정을 확인하세요."
        fi
    done
}
