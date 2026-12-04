#!/bin/bash
# Discover local mount roots for Linux filesystem inspections.

linux_local_mount_paths() {
    local target source filesystem path
    while read -r target source filesystem; do
        case "$filesystem" in
            ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|nilfs2|overlay|tmpfs) ;;
            *)
                [[ "$source" == /dev/* ]] || continue
                ;;
        esac
        # findmnt raw output hex-escapes spaces, backslashes and control characters.
        printf -v path '%b' "$target"
        case "$path" in
            /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) continue ;;
            /*) printf '%s\0' "$path" ;;
        esac
    done
}

# Populate the caller's roots array and report incomplete discovery.
collect_linux_local_scan_roots() {
    local inventory path device root_device complete=true
    roots=(/)
    if inventory="$(findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null)" &&
       [[ -n "$inventory" ]] && root_device="$(stat -Lc '%d' / 2>/dev/null)"; then
        while IFS= read -r -d '' path; do
            if ! device="$(stat -Lc '%d' -- "$path" 2>/dev/null)"; then
                complete=false
            elif [[ "$device" != "$root_device" ]]; then
                roots+=("$path")
            fi
        done < <(linux_local_mount_paths <<< "$inventory")
    else
        complete=false
    fi

    [[ "$complete" == true ]]
}
