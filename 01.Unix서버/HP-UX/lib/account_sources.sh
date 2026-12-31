#!/bin/bash
# /etc/passwd·/etc/group 밖의 계정 저장소(LDAP·NIS 등) 확인. OS 계정 DB를 읽기만 한다.

# results.sh가 없으면 기록하지 않는다.
declare -F command_read >/dev/null || command_read() { :; }
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

# 같은 내용 전체가 원본 출력에 이미 있으면 다시 적지 않는다. 앞의 읽기가 실패했거나 파일이 바뀌었으면 적는다.
# 판정에 쓰는 읽기는 호출자가 따로 한다.
ciip_account_record() {
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -r "$CIIP_COMMAND_LOG.text" ]] && declare -F command_quote >/dev/null && (
        LC_ALL=C
        command_quote "$1" name
        content=$(cat -- "$1" && printf .) && recorded=$(cat -- "$CIIP_COMMAND_LOG.text" && printf .) || exit 1
        content=${content%.}
        recorded=${recorded%.}
        [[ "$content" == *$'\n' ]] || content+=$'\n'
        for tool in 'cat --' "awk '{ print }'" "/usr/xpg4/bin/awk '{ print }'"; do
            # 기록은 빈 줄로 끝나고 다음 명령이나 로그의 끝이 이어진다.
            block=$'\n'"\$ $tool $name"$'\n'"$content"$'\n'
            case $'\n'"$recorded" in *"$block"|*"$block\$ "*) exit 0 ;; esac
        done
        exit 1
    ) 2>/dev/null; then
        return 0
    fi
    command_read "$1"
}

# 0: 외부 저장소를 사용하거나 사용 여부를 확인할 수 없음. 1: 로컬 파일만 사용
# 구형 Solaris의 awk·grep 차이를 피하려고 감지는 bash 내장 기능만 쓴다.
ciip_external_account_source() {
    local db="$1" conf=/etc/nsswitch.conf file line sources="" source os found=0
    file="/etc/$db"
    # NIS의 +/- 항목
    if [[ -f "$file" && -r "$file" ]]; then
        ciip_account_record "$file"
        while IFS= read -r line || [[ -n "$line" ]]; do
            case "$line" in [+-]*) return 0 ;; esac
        done < "$file"
    fi

    os="$(command_exec uname -s)"
    if [[ "$os" == AIX ]]; then

        local user_conf=/etc/security/user ldap_conf=/etc/security/ldap/ldap.cfg
        local ldap_re='^[[:space:]]*ldapservers[[:space:]]*:'
        local attr_re='^[[:space:]]*(SYSTEM|registry)[[:space:]]*=(.*)$'
        [[ -f "$user_conf" && -r "$user_conf" ]] || return 0
        if [[ -f "$ldap_conf" ]]; then
            [[ -r "$ldap_conf" ]] || return 0
            command_exec grep -E "$ldap_re" "$ldap_conf" >/dev/null 2>&1 || :
            while IFS= read -r line || [[ -n "$line" ]]; do
                [[ "$line" =~ $ldap_re ]] && return 0
            done < "$ldap_conf"
        fi
        ciip_account_record "$user_conf"
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ $attr_re ]] || continue
            line="${BASH_REMATCH[2]//[^A-Za-z0-9_]/ }"
            for source in $line; do
                case "$source" in
                    compat|files|NONE|AND|OR|SUCCESS|FAILURE|NOTFOUND|UNAVAIL|TRYAGAIN) ;;
                    *) return 0 ;;
                esac
            done
        done < "$user_conf"
        return 1
    fi


    # 설정이 없는 HP-UX는 로컬(compat)이 기본이나 NIS 클라이언트가 실행 중이면 외부로 본다.
    if [[ ! -e "$conf" ]]; then
        [[ "$os" == HP-UX ]] && ciip_hpux_nis_possible
        return
    fi
    [[ -f "$conf" && -r "$conf" ]] || return 0
    local entry_re="^[[:space:]]*${db}[[:space:]]*:(.*)$" action_re='^(.*)\[[^]]*\](.*)$'
    ciip_account_record "$conf"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        [[ "$line" =~ $entry_re ]] || continue
        found=1
        sources="${BASH_REMATCH[1]}"
        while [[ "$sources" =~ $action_re ]]; do
            sources="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
        done
    done < "$conf"
    if (( ! found )); then
        [[ "$os" == HP-UX ]] && ciip_hpux_nis_possible
        return
    fi
    for source in $sources; do
        case "$source" in
            files|compat|systemd|altfiles|mymachines|myhostname) ;;
            sss)
                # 설정이 없는 sssd는 계정을 제공하지 않는다(RHEL 기본 nsswitch).
                [[ -d /etc/sssd && ! -x /etc/sssd ]] && return 0
                [[ -e /etc/sssd/sssd.conf ]] && return 0
                [[ -d /etc/sssd/conf.d && ! -x /etc/sssd/conf.d ]] && return 0
                compgen -G '/etc/sssd/conf.d/*.conf' >/dev/null && return 0
                ;;
            *) return 0 ;;
        esac
    done
    return 1
}

# 0: ypbind 실행 중이거나 프로세스 조회 실패. 일반 계정에 init이 보이지 않으면 다른 계정의 프로세스가 숨겨진 것이다.
ciip_hpux_nis_possible() {
    local processes line hidden=$EUID
    processes="$(command_exec LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null)" && [[ -n "$processes" ]] || return 0
    while IFS= read -r line; do
        [[ "$line" =~ (^|/)ypbind[[:space:]]*$ ]] && return 0
        [[ "$line" =~ (^|/)init[[:space:]]*$ ]] && hidden=0
    done <<< "$processes"
    (( hidden != 0 ))
}

ciip_getent() {
    command_exec LC_ALL=C getent "$@" 2>/dev/null
}

# 로컬 행과, 외부 저장소를 쓰는 Linux·Solaris에서는 getent로만 보이는 행을 출력한다.
# 조회가 실패해도 받은 행은 점검하되 잘렸을 수 있는 마지막 행은 버린다.
# 셋째 인자가 homes이면 외부 계정 중 홈이 로컬 파일시스템에 있는 행만 더한다. skipped이면 제외한 외부 행만 출력한다.
ciip_account_list() {
    # report_status 호출자는 외부 목록을 확인하지 못하면 받은 행을 유지하면서 실패를 구분한다.
    local unavailable=0
    [[ "${4-}" != report_status ]] || unavailable=1
    local db="$1" file="$2" scope="${3-}" listing fields=7 complete=1 awk_bin=awk
    [[ -r "$file" ]] || return 1
    [[ "$db" == group ]] && fields=4
    [[ -x /usr/xpg4/bin/awk ]] && ! declare -F ciip_solaris_tool >/dev/null && awk_bin=/usr/xpg4/bin/awk
    [[ "$scope" == skipped ]] || command_exec "$awk_bin" '{ print }' "$file"
    ciip_external_account_source "$db" || return 0
    case "$(command_exec uname -s)" in Linux|SunOS) ;; *) return 0 ;; esac
    command -v getent >/dev/null 2>&1 || return "$unavailable"
    listing="$(ciip_getent "$db")" || complete=0
    [[ -n "$listing" ]] || return "$unavailable"
    (( complete == 0 )) || unavailable=0
    local rows
    rows="$(printf '%s\n' "$listing" | "$awk_bin" -F: -v fields="$fields" -v complete="$complete" '
        function emit(row,    part, id) {
            if (split(row, part, ":") != fields) return
            id = part[1] ":" part[3] ":" part[4]
            if (!(id in seen)) { seen[id] = 1; print row }
        }
        FILENAME != "-" { split($0, part, ":"); seen[part[1] ":" part[3] ":" part[4]] = 1; next }
        held != "" { emit(held) }
        { held = $0 }
        END { if (complete && held != "") emit(held) }
    ' "$file" -)"
    [[ -n "$rows" ]] || return "$unavailable"
    case "$scope" in
        homes|skipped) ciip_filter_local_homes "$scope" <<< "$rows" ;;
        *) printf '%s\n' "$rows" ;;
    esac || return $?
    return "$unavailable"
}

ciip_read_link() {
    if command -v readlink >/dev/null 2>&1; then
        readlink "$1" 2>/dev/null
        return
    fi
    local line
    line="$(LC_ALL=C ls -ld "$1" 2>/dev/null)" && [[ "$line" == *" $1 -> "* ]] || return 1
    printf '%s\n' "${line#*" $1 -> "}"
}

# 경로의 링크를 한 단계씩 푼다. 각 단계는 CIIP_REMOTE_MOUNTS와 먼저 대조해 네트워크 마운트에는 접근하지 않는다.
# 1: 네트워크·autofs 마운트를 거치거나 확정할 수 없음.
ciip_home_path_is_local() {
    local rest="${1#/}" current="" part next target hops=0
    while [[ -n "$rest" ]]; do
        part="${rest%%/*}"
        if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
        case "$part" in
            ""|.) continue ;;
            ..) current="${current%/*}"; continue ;;
        esac
        next="$current/$part"
        case "$CIIP_REMOTE_MOUNTS" in *$'\n'"$next"$'\n'*) return 1 ;; esac
        [[ ! -d "${current:-/}" || -x "${current:-/}" ]] || return 1
        if [[ -L "$next" ]]; then
            hops=$((hops + 1))
            (( hops <= 40 )) || return 1
            target="$(ciip_read_link "$next")" && [[ -n "$target" ]] || return 1
            [[ "$target" != /* ]] || current=""
            rest="${target#/}${rest:+/$rest}"
            continue
        fi
        current="$next"
    done
    return 0
}

# 마운트 목록으로 홈의 파일시스템을 판별한다(네트워크 마운트에는 접근하지 않음). 조회 실패면 모두 제외한다.
ciip_filter_local_homes() {
    local want="$1" mounts="" awk_bin=awk
    [[ -x /usr/xpg4/bin/awk ]] && ! declare -F ciip_solaris_tool >/dev/null && awk_bin=/usr/xpg4/bin/awk
    # 출력 열: 마운트 경로, 유형
    case "$(command_exec uname -s)" in
        Linux) mounts="$(command_exec LC_ALL=C findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null |
                   "$awk_bin" '{ print $1, $NF }')" || mounts="" ;;
        SunOS) mounts="$(command_exec "$awk_bin" '{ print $2, $3 }' /etc/mnttab 2>/dev/null)" || mounts="" ;;
    esac
    CIIP_MOUNTS="$mounts" "$awk_bin" -F: '
        BEGIN {
            count = split(ENVIRON["CIIP_MOUNTS"], line, "\n")
            for (i = 1; i <= count; i++) if (split(line[i], part, " ") == 2) {
                path = part[1]; gsub(/\\x20/, " ", path); type[path] = part[2]
            }
            remote = "^(nfs[234]?|nfsdyn|stnfs|cifs|smbfs|smbc|smb3|ncpfs|afs|glusterfs|ceph|lustre|gpfs|9p|davfs|beegfs|cachefs|cachefs3|autofs|virtiofs|vboxsf)$|^fuse($|\\.)"
            for (path in type) if (type[path] ~ remote) print "M" path
        }
        {
            home = $6
            local_home = ("/" in type)
            # 상대 경로는 접근 대상이 아니므로 그대로 둔다.
            if (local_home && home ~ /^\//) {
                if (home ~ /\/\/|\/\.\.?(\/|$)/) local_home = 0
                else {
                    best = "/"
                    for (path in type)
                        if ((home == path || index(home, path "/") == 1) && length(path) > length(best)) best = path
                    local_home = type[best] !~ remote
                }
            }
            print (local_home ? 1 : 0) $0
        }
    ' | {
        local CIIP_REMOTE_MOUNTS=$'\n' row flag home
        while IFS= read -r row; do
            flag="${row:0:1}"
            row="${row:1}"
            if [[ "$flag" == M ]]; then
                CIIP_REMOTE_MOUNTS+="$row"$'\n'
                continue
            fi
            if [[ "$flag" == 1 ]]; then
                IFS=: read -r _ _ _ _ _ home _ <<< "$row"
                [[ "$home" != /* ]] || ciip_home_path_is_local "$home" || flag=0
            fi
            if [[ "$want" == homes && "$flag" == 1 ]] || [[ "$want" != homes && "$flag" == 0 ]]; then
                printf '%s\n' "$row"
            fi
        done
    }
}

# 호출부의 diagnosis_result·status·inspection_summary·command_result·command_executed를 다룬다.
# 외부 저장소가 있으면 조회 상태를 증적에 남기고 양호를 수동진단으로 낮춘다.
ciip_account_gate() {
    local db state external=0 queried=0 homes="" skipped
    [[ "${1-}" != --homes ]] || { homes="$2"; shift 2; }
    for db in "$@"; do
        ciip_external_account_source "$db" || continue
        external=1
        case "$(command_exec uname -s)" in
            Linux|SunOS)
                if ! command -v getent >/dev/null 2>&1; then
                    state="getent 없음, 로컬 파일만 점검"
                elif ciip_getent "$db" >/dev/null; then
                    queried=1
                    state="getent 조회 성공(전체 열거는 보장되지 않음)"
                else
                    state="getent 조회 실패"
                fi
                command_executed+="; getent $db"
                ;;
            *) state="외부 저장소 조회 안 함, 로컬 파일만 점검" ;;
        esac
        command_result+=$'\n'"- 외부 계정 저장소($db): $state"
        if [[ -n "$homes" ]]; then
            skipped="$(ciip_account_list passwd "$homes" skipped | grep -c . || true)"
            if (( ${skipped:-0} > 0 )); then
                command_result+=$'\n'"- 검사하지 않은 외부 계정 홈: ${skipped}개 (네트워크·autofs 마운트(링크 포함)이거나 마운트·링크 확인 불가)"
                if [[ "$diagnosis_result" == GOOD ]]; then
                    diagnosis_result="MANUAL"
                    status="수동진단"
                fi
                [[ "$diagnosis_result" != MANUAL ]] ||
                    inspection_summary="홈 디렉터리를 검사하지 않은 외부 계정이 ${skipped}개 있습니다. 해당 홈을 직접 점검하세요."
            fi
        fi
    done
    (( external )) || return 0
    if [[ "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="외부 계정 저장소(LDAP·NIS 등)를 사용하거나 사용 여부를 확인할 수 없어 전체 계정·그룹을 확인했다고 볼 수 없습니다. 외부 계정·그룹을 추가로 점검하세요."
    elif [[ "$diagnosis_result" == VULNERABLE ]] && (( queried )); then
        inspection_summary+=" (점검 대상에 getent로 조회한 외부 계정이 포함될 수 있습니다.)"
    fi
}

# 0: root 외 일반 사용자 계정 없음, 1: 있음, 2: 확인 불완전, 3: 낮은 UID 서비스 계정만 있음.
# 일반 사용자: UID 100 이상의 로그인 가능 셸, /home 아래 홈의 로그인 가능 계정, root 외 UID 0.
# 이름이 알려진 기본 시스템 계정은 낮은·예약 UID에서만 제외한다. 그 밖의 계정 중 셸이 지정된
# UID 100 미만은 서비스 계정(3), 예약 UID는 1, 셸 칸이 비어 있으면 2.
# 일반 사용자가 없을 때 찾은 서비스 계정 목록은 표준 출력으로 낸다.
ciip_root_only_accounts() {
    local file="${1:-/etc/passwd}" rows rc=0 awk_bin=awk
    [[ -x /usr/xpg4/bin/awk ]] && ! declare -F ciip_solaris_tool >/dev/null && awk_bin=/usr/xpg4/bin/awk
    [[ -f "$file" && -r "$file" ]] || return 2
    rows="$(ciip_account_list passwd "$file")" || return 2
    printf '%s\n' "$rows" | "$awk_bin" -F: '
        /^[ \t]*$/ || /^#/ { next }
        # NIS 계정을 끌어오는 + - 행의 UID는 사용자 계정의 UID가 아니다.
        /^[+-]/ || NF != 7 || $1 == "" || $3 !~ /^-?[0-9]+$/ { bad=1; next }
        $1 == "root" && $3+0 == 0 { root=1; next }
        $3+0 == 0 { user=1; next }
        $7 ~ /(^|\/)(nologin|false)$/ { next }
        { reserved = ($3+0 < 0 || $3+0 == 60001 || $3+0 == 60002 || $3+0 == 65534 || $3+0 >= 4294967294) }
        $1 ~ /^(daemon|bin|sys|adm|uucp|nuucp|lp|lpd|listen|smmsp|nobody|nobody4|noaccess)$/ && (reserved || $3+0 < 100) { next }
        (!reserved && $3+0 >= 100) || $6 ~ /^(\/export)?\/home\// { user=1; next }
        $7 != "" && reserved { user=1; next }
        $7 != "" { low = low (low == "" ? "" : ", ") $1 "(UID " $3 ", " $7 ")"; next }
        { bad=1 }
        END {
            if (user) exit 1
            if (low != "") print low
            if (bad || !root) exit 2
            if (low != "") exit 3
        }
    ' || rc=$?
    (( rc != 1 )) || return 1
    (( rc == 0 || rc == 3 )) || return 2
    ! ciip_external_account_source passwd || return 2
    return "$rc"
}
