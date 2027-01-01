# 판정이 끝난 뒤에만 호출한다. 새 조회 결과를 기존 근거와 구분한다.
unix_ref_lines() {
    local ref_title="$1" ref_text="${2:-없음}" ref_line ref_shown=0 ref_total=0 ref_existing=""
    if [[ "$ref_title" == *"연속 규칙·옵션" ]]; then
        # 본문에서 이 파일의 물리 행 번호만 떼고, 같은 내용의 행을 대조한다.
        ref_existing=$(awk -v prefix="- ${ref_title% 연속 규칙·옵션}:" '
            index($0,prefix)==1 {
                line=substr($0,length(prefix)+1)
                if (sub(/^[0-9]+: /,"",line)) print line
            }' <<< "$command_result") || ref_existing=""
        ref_existing=$'\n'"$ref_existing"$'\n'
        ref_total=$(awk 'NF {n++} END {print n+0}' <<< "$ref_text") || ref_total="확인 불가"
    fi
    while IFS= read -r ref_line; do
        [[ -n "$ref_line" ]] || continue
        # 긴 규칙 목록은 원본 출력에 전부 남긴다. 경로와 제목의 반복으로
        # 저장할 JSON이 커지지 않도록 현황에는 앞부분만 싣는다.
        if [[ "$ref_title" == *"연속 규칙·옵션" && -n "${CIIP_COMMAND_LOG:-}" ]]; then
            # 옵션이 없어 본문에 이미 원문이 남은 규칙은 다시 표시하지 않는다.
            if [[ "$ref_existing" == *$'\n'"$ref_line"$'\n'* ]]; then
                continue
            fi
            if (( ref_shown == 20 )); then
                command_result+=$'\n'"- 참고 $ref_title: 총 ${ref_total}건, 앞 20건 이후 생략 (전체 규칙은 원본 출력 참조)"
                break
            fi
            ref_shown=$((ref_shown + 1))
        fi
        command_result+=$'\n'"${ref_indent:-}- 참고 $ref_title: $ref_line"
    done <<< "$ref_text"
    return 0
}

# 저장을 호출하는 셸에서 기록을 전환한다. 명령 치환에는 분리된 로그만 넘긴다.
unix_ref_record() {
    if ciip_reference_begin; then
        "$@" || unix_ref_lines "조회" "확인 불가"
        ciip_reference_end
    else
        unix_ref_lines "조회" "확인 불가 (임시 저장 실패)"
    fi
}

unix_ref_file() {
    unix_ref_record unix_ref_read_file "$@"
}

# 필요한 줄을 골라 원문 그대로 남긴다.
unix_ref_read_file() {
    local ref_key="$1" ref_path="$2" ref_title="$3" ref_arg="${4:-}" ref_rows ref_dir
    ref_dir="${ref_path%/*}"
    while [[ ! -e "$ref_dir" && "$ref_dir" == /?*/* ]]; do ref_dir="${ref_dir%/*}"; done
    if [[ ! -e "$ref_path" && ! -L "$ref_path" && -x "$ref_dir" ]]; then
        ref_rows="파일 없음"
    elif [[ ! -f "$ref_path" || ! -r "$ref_path" ]] ||
        ! ref_rows=$(command_exec awk -v pick="$ref_key" -v select_arg="$ref_arg" \
            -f "$SCRIPT_DIR/lib/commercial_reference.awk" "$ref_path" 2>/dev/null); then
        ref_rows="확인 불가"
    fi
    local ref_display ref_count
    ciip_display_name ref_display "$ref_path"
    # 공유 경로도 원문 그대로 두며, 긴 목록의 나머지는 원본 출력에 남는다.
    case "$ref_key" in
        exports|dfstab|anon)
            if [[ -n "$ref_rows" && -n "${CIIP_COMMAND_LOG:-}" ]]; then
                ref_count=$(awk 'END {print NR}' <<< "$ref_rows") || ref_count=0
                if (( ref_count > 20 )); then
                    ref_rows=$(awk 'NR<=20' <<< "$ref_rows") || ref_rows="확인 불가"
                    ref_rows+=$'\n'"총 ${ref_count}건, 앞 20건 이후 생략 (원본 출력 참조)"
                fi
            fi ;;
    esac
    unix_ref_lines "$ref_display $ref_title" "${ref_rows:-설정 없음}"
}

# ls는 인수 순서와 다르게 정렬한다. 정상 행은 경로와 함께 그대로 두고
# 일부 조회 실패 시 출력되지 않은 경로만 별도로 표시한다.
unix_ref_listing() {
    local ref_output ref_item ref_row ref_found
    if ref_output=$(command_exec LC_ALL=C ls -ldn "$@" 2>/dev/null) && [[ -n "$ref_output" ]]; then
        printf '%s\n' "$ref_output"
        return 0
    fi
    [[ -z "$ref_output" ]] || printf '%s\n' "$ref_output"
    for ref_item in "$@"; do
        ref_found=""
        while IFS= read -r ref_row; do
            [[ "$ref_row" == *" /"* ]] || continue
            ref_row="/${ref_row#* /}"
            if [[ "$ref_row" == "$ref_item" || "$ref_row" == "$ref_item -> "* ]]; then
                ref_found=yes
                break
            fi
        done <<< "$ref_output"
        [[ -n "$ref_found" ]] || printf '확인 불가 (%s)\n' "$ref_item"
    done
    return 0
}

unix_ref_metadata() {
    local ref_listing
    if ! ref_listing=$(unix_ref_listing "$@"); then
        ref_listing="확인 불가"
    fi
    unix_ref_lines "파일 속성" "$ref_listing"
}

unix_ref_su() {
    local ref_line ref_groups ref_name ref_owner="${3:-}"
    unix_ref_file su "$1" sugroups
    ref_line="${command_result##*$'\n'}"
    if [[ -n "$ref_owner" ]]; then
        unix_ref_file su_group "$2" "$ref_owner 구성원" "$ref_owner"
    fi
    [[ "$ref_line" == *"sugroups: root="* ]] || return 0
    ref_groups="${ref_line##*root=}"
    while [[ -n "$ref_groups" ]]; do
        ref_name="${ref_groups%%,*}"
        if [[ "$ref_groups" == *,* ]]; then ref_groups="${ref_groups#*,}"; else ref_groups=""; fi
        ref_name="${ref_name//[[:space:]]/}"
        ref_name="${ref_name#!}"
        case "$ref_name" in ""|ALL|설정없음|빈값) continue ;; esac
        # 소유 그룹은 위에서 같은 이름의 행을 모두 표시했다.
        [[ "$ref_name" != "$ref_owner" ]] || continue
        unix_ref_file group "$2" "$ref_name 구성원" "$ref_name"
    done
}

unix_ref_trusted() (
    local ref_dir ref_file
    local -a ref_batch=()
    shopt -s nullglob dotglob
    for ref_dir in "$1"/*; do
        [[ "$ref_dir" != "$1/system" && -d "$ref_dir" && ! -L "$ref_dir" ]] || continue
        if [[ ! -r "$ref_dir" || ! -x "$ref_dir" ]]; then
            printf '%s\n' "$ref_dir 확인 불가"
            continue
        fi
        for ref_file in "$ref_dir"/*; do
            ref_batch+=("$ref_file")
            if (( ${#ref_batch[@]} == 32 )); then
                unix_ref_listing "${ref_batch[@]}"
                ref_batch=()
            fi
        done
    done
    if (( ${#ref_batch[@]} )); then
        unix_ref_listing "${ref_batch[@]}"
    fi
)

# 검색 범위를 넓히지 않는다. 표시용 이스케이프를 실제 경로로 해석하지 않는다.
unix_ref_inventory() {
    unix_ref_record unix_ref_read_inventory "$@"
}

unix_ref_read_inventory() {
    local ref_prefix="$1" ref_line ref_path ref_count=0
    local ref_indent=""
    local -a ref_batch=()
    if [[ "$ref_prefix" == "  - " ]]; then ref_indent="  "; fi
    while IFS= read -r ref_line; do
        [[ "$ref_line" == "$ref_prefix"/* ]] || continue
        ref_path="${ref_line#"$ref_prefix"}"
        if [[ "$ref_path" == *\\* ]]; then
            unix_ref_lines "파일 속성" "확인 불가 ($ref_path)"
        else
            ref_batch+=("$ref_path")
            if (( ${#ref_batch[@]} == 16 )); then
                unix_ref_metadata "${ref_batch[@]}"
                ref_batch=()
            fi
        fi
        ref_count=$((ref_count + 1))
        if [[ "$ref_prefix" == '  - ' && "$ref_count" == 50 ]]; then
            unix_ref_lines "속성 표시 범위" "숨김 항목 중 처음 50개까지"
            break
        fi
    done <<< "$command_result"
    if (( ${#ref_batch[@]} )); then unix_ref_metadata "${ref_batch[@]}"; fi
    return 0
}

unix_ref_trust() {
    local ref_path
    for ref_path in "$@"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        if [[ -L "$ref_path" ]]; then
            unix_ref_lines "$ref_path 신뢰 대상" "확인 불가 (링크)"
        else
            unix_ref_file trust "$ref_path" "신뢰 대상"
        fi
    done
}

unix_ref_wrappers() {
    unix_ref_file wrappers "$1/hosts.allow" "연속 규칙·옵션"
    unix_ref_file wrappers "$1/hosts.deny" "연속 규칙·옵션"
}

unix_ref_pf() {
    unix_ref_record unix_ref_read_pf "$@"
}

unix_ref_read_pf() {
    local ref_diff
    [[ -e "$1" || -L "$1" ]] || return 0
    # 앞서 수집한 pfctl -sr 결과를 사용한다. 설정 자체와 전체 명령 기록은 출력하지 않는다.
    if [[ "$command_result" != *"PF 기본 규칙 목록: 출력 "* || ! -f "$1" || ! -r "$1" || -z "${CIIP_COMMAND_LOG:-}" ]] ||
        ! ref_diff=$(command_exec awk -v pick=pf -f "$SCRIPT_DIR/lib/commercial_reference.awk" \
            "$CIIP_REFERENCE_MAIN.text" "$1" 2>/dev/null); then
        ref_diff="확인 불가"
    fi
    unix_ref_lines "$1 실행 규칙과 문구 차이" "${ref_diff:-없음}"
}

unix_ref_anonymous() {
    unix_ref_file anonymous "$1/vsftpd.conf" anonymous_enable
    unix_ref_file anonymous "$1/vsftpd/vsftpd.conf" anonymous_enable
}

unix_ref_nis() {
    local ref_script ref_service ref_names=""
    for ref_script in "$1"/rc*.d/S*; do
        [[ -f "$ref_script" && -x "$ref_script" ]] || continue
        ref_service="${ref_script##*/S}"
        while [[ "$ref_service" == [0-9]* ]]; do ref_service="${ref_service#?}"; done
        case "$ref_service" in
            nis|nis.*|nisd*|NIS|NIS.*|ypbind*|ypserv*|yppasswdd*|ypxfrd*|ypupdated*|yp|rc.nis|rc.yp|rpc.nisd)
                ref_names+="$ref_script"$'\n' ;;
        esac
    done
    unix_ref_lines "NIS 시작 스크립트" "${ref_names:-없음}"
    unix_ref_file inittab "$2" "NIS 기동"
}

unix_ref_privacy() {
    local ref_path ref_scope
    for ref_path in "$1/mail/sendmail.cf" "$1/sendmail.cf"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        ref_scope=single
        if [[ "$command_result" == *"$ref_path restrictqrun: 확인 불가"* ||
              "$command_result" == *"$ref_path: 조회 불가"* ]]; then ref_scope=review; fi
        unix_ref_file privacy "$ref_path" "중복·해석 불가 PrivacyOptions" "$ref_scope"
    done
}

unix_ref_relay() {
    local ref_path ref_map=0
    for ref_path in "$1/mail/sendmail.cf" "$1/sendmail.cf"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        unix_ref_file relay "$ref_path" "릴레이 규칙"
        if [[ "$command_result" == *"릴레이 규칙: Kaccess"* ]]; then ref_map=1; fi
    done
    if (( ref_map )); then unix_ref_file access "$1/mail/access" "RELAY 허용 원본"; fi
    for ref_path in "$1/exim.conf" "$1/exim/exim.conf" "$1/exim/configure" "$1/exim4/exim4.conf" "$1/exim4/exim4.conf.template" "$1/exim4/configure"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        unix_ref_file exim "$ref_path" "Exim 허용 호스트"
    done
    unix_ref_file networks "$1/postfix/main.cf" mynetworks
}

unix_ref_dns() {
    local ref_key="$1" ref_etc="$2" ref_conf="${3:-${CIIP_BIND_CONFIG:-}}"
    [[ "$command_result" != *"- 읽은 설정: "* ]] || return 0
    if [[ "$ref_conf" == /* ]]; then
        unix_ref_file "$ref_key" "$ref_conf" "allow-$ref_key"
    elif [[ "$ref_key" == transfer ]]; then
        unix_ref_file transfer "$ref_etc/named.conf" "기본 후보 allow-transfer"
        unix_ref_file transfer "$ref_etc/bind/named.conf" "기본 후보 allow-transfer"
    else
        unix_ref_lines "allow-update" "확인 불가 (실제 설정 경로 미확정)"
    fi
}

unix_ref_ftp_lists() {
    unix_ref_record unix_ref_read_ftp_lists "$@"
}

unix_ref_read_ftp_lists() {
    local ref_line ref_path ref_rows ref_listing ref_uid ref_other ref_quoted ref_entry
    while IFS= read -r ref_line; do
        case "$ref_line" in
            "- FTP 계정 차단 파일 (/"*|"- vsftpd 차단 목록 (/"*|"- vsftpd 허용 목록 (/"*) ;;
            *) continue ;;
        esac
        ref_path="${ref_line#*(}"
        ref_path="${ref_path%): *}"
        ref_uid=""
        # 판정 단계에서 기록한 숫자 UID만 재사용한다. 이름은 로컬 passwd에서 찾는다.
        command_quote "$ref_path" ref_quoted
        if [[ -n "${CIIP_REFERENCE_MAIN:-}" && -f "$CIIP_REFERENCE_MAIN.text" && -r "$CIIP_REFERENCE_MAIN.text" ]]; then
            while IFS= read -r ref_entry; do
                [[ "$ref_entry" == "$ LC_ALL=C ls -ldnL $ref_quoted" ]] || continue
                IFS= read -r ref_listing || break
                [[ "$ref_listing" == -*" $ref_path" ]] || continue
                read -r ref_other ref_other ref_uid ref_other <<< "$ref_listing" || ref_uid=""
                break
            done < "$CIIP_REFERENCE_MAIN.text" || ref_uid=""
        fi
        if [[ ! -f "$ref_path" || ! -r "$ref_path" || ! -f "$1" || ! -r "$1" ]] ||
            ! ref_rows=$(command_exec awk -v pick=ftp_list -v owner="$ref_uid" -f "$SCRIPT_DIR/lib/commercial_reference.awk" "$1" "$ref_path" 2>/dev/null); then
            ref_rows="확인 불가"
        fi
        unix_ref_lines "$ref_path 로컬 계정 대조" "${ref_rows:-일치 없음}"
    done <<< "$command_result"
}

unix_ref_snmp() {
    local ref_path
    for ref_path in "$@"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        unix_ref_file snmp "$ref_path" "접근 설정"
    done
}

unix_ref_banners() {
    local ref_path
    unix_ref_file text "$1/motd" "본문"
    unix_ref_file text "$1/issue" "본문"
    for ref_path in "$1/mail/sendmail.cf" "$1/sendmail.cf"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        unix_ref_file greeting "$ref_path" SmtpGreetingMessage
    done
}

unix_ref_telnet() {
    local ref_line ref_path
    unix_ref_file telnet "$1/inetd.conf" "Telnet 등록"
    while IFS= read -r ref_line; do
        [[ "$ref_line" == "- Telnet 배너 (/"* ]] || continue
        ref_path="${ref_line#*(}"
        ref_path="${ref_path%): *}"
        [[ "$ref_path" != "$1/issue" ]] || continue
        if [[ -L "$ref_path" ]]; then unix_ref_lines "Telnet 배너" "확인 불가 (링크)"
        else unix_ref_file text "$ref_path" "Telnet 배너 본문"; fi
    done <<< "$command_result"
}

unix_ref_log_rules() {
    local ref_path
    for ref_path in "$1/syslog.conf" "$1/rsyslog.conf" "$1"/rsyslog.d/*.conf "$1/syslog-ng/syslog-ng.conf"; do
        [[ -e "$ref_path" || -L "$ref_path" ]] || continue
        unix_ref_file syslog "$ref_path" "로그 설정"
    done
}

# 저장소 갱신이나 외부 접속 없이 로컬 캐시만 사용한다.
unix_ref_pkg_filter() (
    set -o pipefail
    local ref_key="$1"
    shift
    LC_ALL=C pkg "$@" | awk -v pick="$ref_key" -f "$SCRIPT_DIR/lib/commercial_reference.awk"
)

unix_ref_pkg() {
    unix_ref_record unix_ref_read_pkg "$@"
}

unix_ref_read_pkg() {
    local ref_key="$1" ref_text ref_label
    shift
    ref_label="pkg $*"
    if ! ref_text=$(command_pipeline "$ref_label | awk -v pick=$ref_key -f '$SCRIPT_DIR/lib/commercial_reference.awk'" \
            unix_ref_pkg_filter "$ref_key" "$@" 2>/dev/null); then ref_text="확인 불가"; fi
    unix_ref_lines "$ref_label (로컬 정보)" "${ref_text:-없음}"
}
