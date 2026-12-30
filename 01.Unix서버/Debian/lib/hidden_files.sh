#!/bin/bash
# names를 요청한 경우에만 경로를 함께 수집한다.
# results.sh가 없으면 기록하지 않는다.
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

hidden_mount_table() {
    local os="$1"
    case "$os" in
        Linux)
            command_exec LC_ALL=C awk '{
                for (i=7; i<=NF && $i!="-"; i++) {}
                if (i+3>NF || $5!~/^\//) exit 1
                print $(i+1) "\t" $5
            }' /proc/self/mountinfo ;;
        SunOS|HP-UX)
            command_exec LC_ALL=C awk 'NF && $1!~/^#/ {
                if (NF<4 || $2!~/^\//) exit 1
                print $3 "\t" $2
            }' /etc/mnttab ;;
        AIX)
            command_exec LC_ALL=C mount | LC_ALL=C awk '
                $1=="node" || $1~/^-+$/ || !NF {next}
                $1~/^\// && $2~/^\// && NF>=3 {print $3 "\t" $2; next}
                $3~/^\// && NF>=4 {print $4 "\t" $3; next}
                {exit 1}' ;;
        *) return 1 ;;
    esac
}

hidden_mount_class() {
    case "$1" in
        ext2|ext3|ext4|xfs|btrfs|jfs|jfs2|hfs|vxfs|ufs|zfs|vfat|msdos|exfat|ntfs|ntfs3|udfs|udf|iso9660|cdfs|squashfs|erofs|reiserfs|f2fs|overlay|tmpfs|ramfs) echo local ;;
        nfs|nfs[234]|nfs4.*|cifs|smbfs|smb3|sshfs|fuse.sshfs|afs|ceph|glusterfs|fuse.glusterfs|9p|autofs) echo network ;;
        proc|procfs|sysfs|dev|devfs|devtmpfs|devpts|devfd|fdfs|fd|mntfs|objfs|sharefs|ctfs|contract|namefs|specfs|sockfs|fifofs|doorfs|swapfs|mqueue|cgroup|cgroup2|pstore|securityfs|debugfs|tracefs|configfs|fusectl|hugetlbfs|bpf|efivarfs|binfmt_misc|nsfs|rpc_pipefs) echo virtual ;;
        *) echo unknown ;;
    esac
}

hidden_inventory() {
    local os="$1" before after type mount class other other_class pattern entry counts
    local i j shm=false root_found=0 scanned=0 remote=0 virtual=0 unknown=0 errors=0 files=0 dirs=0 links=0
    local prune=true path skip
    local -a points=() classes=() expression=() excluded=()
    # Solaris 10의 기본 find에는 -path가 없다. 그때는 전체를 찾은 뒤 결과에서 경로로 뺀다.
    [[ "$os" == Linux ]] || command_exec find / -prune -path / >/dev/null 2>&1 || prune=false
    before="$(hidden_mount_table "$os")" && [[ -n "$before" ]] || return 1
    while IFS=$'\t' read -r type mount; do
        [[ -n "$type" && "$mount" == /* && "$mount" != *$'\t'* ]] || return 1
        # mountinfo/mnttab encode spaces. An unrepresentable record invalidates the inventory.
        mount="${mount//\\040/ }"
        [[ "$mount" != *'\'* && "$mount" != *'//'* && "$mount/" != *'/../'* && "$mount/" != *'/./'* ]] || return 1
        for other in ${points[@]+"${points[@]}"}; do [[ "$other" != "$mount" ]] || return 1; done
        class="$(hidden_mount_class "$type")"
        # Linux containers often mount /dev as tmpfs, while a tmpfs /tmp stores real files.
        if [[ "$os" == Linux && "$mount" == /dev && "$type" == tmpfs ]]; then class=virtual; fi
        if [[ "$os" == Linux && "$mount" == /dev/shm && "$type" == tmpfs ]]; then shm=true; fi
        if [[ "$mount" == / ]]; then
            root_found=1
            [[ "$class" == local ]] || return 1
        fi
        points+=("$mount")
        classes+=("$class")
    done <<< "$before"
    (( root_found )) || return 1
    for ((i=0; i<${#points[@]}; i++)); do
        mount="${points[i]}"; class="${classes[i]}"
        case "$class" in
            network) remote=$((remote+1)); continue ;;
            virtual) virtual=$((virtual+1)); continue ;;
            unknown) unknown=$((unknown+1)); continue ;;
        esac
        # A pseudo filesystem can itself contain tmpfs or bind mounts (for example, /proc).
        for ((j=0; j<${#points[@]}; j++)); do
            other="${points[j]}"; other_class="${classes[j]}"
            # This independent Linux tmpfs stores user-created shared memory objects.
            if [[ "$shm" == true && "$other" == /dev && "$other_class" == virtual &&
                  ( "$mount" == /dev/shm || "$mount" == /dev/shm/* ) ]]; then continue; fi
            if [[ "$other" != / && "$mount" == "$other/"* && "$other_class" != local ]]; then
                class="$other_class"; break
            fi
        done
        case "$class" in
            network) remote=$((remote+1)); continue ;;
            virtual) virtual=$((virtual+1)); continue ;;
            unknown) unknown=$((unknown+1)); continue ;;
        esac
        expression=("$mount" -xdev)
        excluded=()
        if [[ -n "${CIIP_TMP_ROOT:-}" && "$CIIP_TMP_ROOT" == "${mount%/}/"* ]]; then
            excluded+=("$CIIP_TMP_ROOT")
            pattern="${CIIP_TMP_ROOT//\*/\\*}"; pattern="${pattern//\?/\\?}"; pattern="${pattern//\[/\\[}"
            expression+=(-path "$pattern" -prune -o)
        fi
        # Explicit pruning also covers same-device binds and automount boundaries.
        for other in "${points[@]}"; do
            [[ "$other" != "$mount" && "$other" == "${mount%/}/"* ]] || continue
            excluded+=("$other")
            pattern="${other//\*/\\*}"; pattern="${pattern//\?/\\?}"; pattern="${pattern//\[/\\[}"
            expression+=(-path "$pattern" -prune -o)
        done
        [[ "$prune" == true ]] || expression=("$mount" -xdev)
        if [[ "${2:-}" == names || "$prune" == false ]]; then
            local display
            local -a output=(-printf '%y%p\0')
            # 상용 Unix의 find에는 -printf가 없다.
            [[ "$os" == Linux ]] || output=(-exec "$BASH" -c '
                for entry do
                    if [[ -L "$entry" ]]; then kind=l
                    elif [[ -d "$entry" ]]; then kind=d
                    elif [[ -f "$entry" ]]; then kind=f
                    else exit 1
                    fi
                    printf "%s%s\0" "$kind" "$entry"
                done
            ' bash {} +)
            if command_exec LC_ALL=C find "${expression[@]}" -name '.*' ! -name . ! -name .. \
                    \( -type f -o -type d -o -type l \) "${output[@]}" 2>/dev/null |
                while IFS= read -r -d '' entry; do
                    skip=false
                    if [[ "$prune" == false ]]; then
                        for path in ${excluded[@]+"${excluded[@]}"}; do
                            [[ "${entry:1}" != "$path" && "${entry:1}" != "$path/"* ]] || { skip=true; break; }
                        done
                    fi
                    [[ "$skip" == false ]] || continue
                    if [[ "${2:-}" != names ]]; then printf '%s\n' "${entry:0:1}"; continue; fi
                    ciip_display_name display "${entry:1}"
                    printf '%s  - %s\n' "${entry:0:1}" "$display"
                done; then
                scanned=$((scanned+1))
            else
                errors=$((errors+1))
            fi
            continue
        fi
        if counts="$(set -o pipefail; command_exec LC_ALL=C find "${expression[@]}" -name '.*' ! -name . ! -name .. \
                \( -type f -o -type d -o -type l \) -exec /bin/sh -c '
                    f=0; d=0; l=0
                    for p do
                        if [ -L "$p" ]; then l=$((l+1))
                        elif [ -d "$p" ]; then d=$((d+1))
                        elif [ -f "$p" ]; then f=$((f+1))
                        else exit 1
                        fi
                    done
                    printf "%s %s %s\n" "$f" "$d" "$l"
                ' sh {} + 2>/dev/null | awk '{f+=$1; d+=$2; l+=$3} END {printf "%.0f %.0f %.0f",f,d,l}')"; then
            scanned=$((scanned+1))
        else
            errors=$((errors+1))
        fi
        [[ "$counts" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)$ ]] || return 1
        files=$((files+BASH_REMATCH[1])); dirs=$((dirs+BASH_REMATCH[2])); links=$((links+BASH_REMATCH[3]))
    done
    after="$(hidden_mount_table "$os")" && [[ "$before" == "$after" ]] || errors=$((errors+1))
    printf '%s %s %s %s %s %s %s %s\n' "$scanned" "$remote" "$virtual" "$unknown" "$errors" "$files" "$dirs" "$links"
}

audit_local_hidden_files() {
    local values os scanned remote virtual unknown errors files dirs links
    diagnosis_result=MANUAL; status=수동진단
    inspection_summary="마운트 목록과 접근 권한을 확인하고 로컬 파일시스템의 숨김 항목 용도를 검토하세요."
    command_executed=""  # RedHat and Solaris still pass this; the recorded commands are used.
    command_result=$'- 숨김 항목 집계: 확인 불가 (마운트 범위 또는 검색 결과 미확인)\n- 확인 범위: 로컬 파일시스템 (네트워크·자동 마운트 및 가상 파일시스템 제외)'
    os="$(command_exec uname -s)" || return 0
    if values="$(set -o pipefail; hidden_inventory "$os" "${1:-}" 2>/dev/null)"; then
        local names="" has_entries=0
        if [[ "$values" == *$'\n'* ]]; then
            has_entries=1
            names="$(awk '
                function group(k, label, i) {
                    printf "- %s: %d개\n", label, n[k]
                    for (i=1; i<=n[k]; i++) if (path[k,i] != "") print path[k,i]
                }
                /^[fdl]/ { k=substr($0,1,1); path[k,++n[k]]=substr($0,2) }
                END { group("f","숨김 파일"); group("d","숨김 디렉터리"); group("l","숨김 링크") }
            ' <<< "$values")" || return 0
            values="${values##*$'\n'}"
        fi
        [[ "$values" =~ ^[0-9]+(\ [0-9]+){7}$ ]] || return 0
        read -r scanned remote virtual unknown errors files dirs links <<< "$values"
        # 검색을 마친 마운트가 없으면 0개가 아니라 확인하지 못한 것이다.
        if (( scanned == 0 && errors > 0 && !(files || dirs || links || has_entries) )); then
            names="- 숨김 파일·디렉터리·링크: 확인 불가 (검색 실패)"
            inspection_summary="숨김 파일 검색에 실패했습니다. 파일시스템 검색 권한과 find 명령을 확인하고 숨김 항목을 직접 점검하세요."
        elif [[ -z "$names" ]]; then
            printf -v names -- '- 숨김 파일: %s개\n- 숨김 디렉터리: %s개\n- 숨김 링크: %s개' "$files" "$dirs" "$links"
        fi
        printf -v command_result -- '- %s: %s개\n' \
            "검색을 마친 로컬 마운트" "$scanned" "제외한 네트워크·자동 마운트" "$remote" "제외한 가상 마운트" "$virtual" \
            "종류를 알 수 없는 마운트" "$unknown" "검색·범위 오류" "$errors"
        command_result="$names"$'\n'"${command_result%$'\n'}"
        if (( scanned && !(unknown || errors || files || dirs || links || has_entries) )); then
            diagnosis_result=GOOD; status=양호
            inspection_summary="확인한 로컬 파일시스템 전체에서 숨김 파일·디렉터리·링크를 찾지 못했습니다."
        fi
    fi
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -o pipefail
    # The parent exports its command log; this worker appends to it.
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -r "${BASH_SOURCE[0]%/*}/results.sh" ]]; then
        parent_log=$CIIP_COMMAND_LOG
        source "${BASH_SOURCE[0]%/*}/results.sh"
        CIIP_COMMAND_LOG=$parent_log
    fi
    hidden_inventory "$1"
fi
