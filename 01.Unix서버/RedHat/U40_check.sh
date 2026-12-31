#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-40
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : NFS 접근 통제
# @Description : NFS exports 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    if [[ -f "$file" ]] &&
       metadata="$(command_exec stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="${file} 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=" / 확장 ACL 또는 권한 표시 확인 필요"
                inspection_summary="${file}의 유효 접근 권한을 확인하세요."
                return 0
            fi
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="${file} 소유자가 허용되며 권한이 ${allowed}의 허용 비트 범위에 있습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="${file} 소유자가 허용되지 않거나 ${allowed}의 허용 비트 범위를 벗어났습니다."
        fi
    fi
}



ITEM_ID="U-40"
ITEM_NAME="NFS 접근 통제"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="접근 권한이 없는 비인가자의 접근을 통제하기 위함"
GUIDELINE_THREAT="접근 통제 설정이 적절하지 않을 경우, 인증 절차 없이 비인가자가 디렉터리나 파일의 접근이 가능하며, 해당 공유 시스템에 원격으로 마운트하여 중요 파일을 변조하거나 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접근 통제가 설정되어 있으며 NFS 설정 파일 접근 권한이 644 이하인 경우"
GUIDELINE_CRITERIA_BAD="접근 통제가 설정되어 있지 않고 NFS 설정 파일 접근 권한이 644를 초과하는 경우"
GUIDELINE_REMEDIATION="NFS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 불가피하게 사용 시 접근 통제 설정 및 NFS 설정 파일 접근 권한 644 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

diagnose() {
    local status="" inspection_summary="" command_result=""
    local file counts rows=0 unrestricted=0 open_shares=0 unsafe_options=0 bad_permissions=0 unknown=0
    local directory_evidence=""
    local display permissions="" shares="" broad="" options="" failures="" detail tag line column option
    if [[ ( -e /etc/exports.d || -L /etc/exports.d ) &&
          ( ! -d /etc/exports.d || ! -r /etc/exports.d || ! -x /etc/exports.d ) ]]; then
        unknown=$((unknown + 1))
        directory_evidence=$'\n- /etc/exports.d: 확인 불가 (공유 설정 파일 목록 조회 실패)'
    fi
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_linux_root_file "$file" 0644
        ciip_display_name display "$file"
        # NFS 설정 파일은 접근 통제와 권한으로 판정한다(소유자만으로 취약 아님).
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한\ ([0-7]+)$ ]] &&
            (( (8#${BASH_REMATCH[1]} & ~8#644) == 0 )); then
            diagnosis_result="GOOD"
        fi
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1))
                permissions+=$'\n'"  - $display (${command_result#"$file "})" ;;
            MANUAL) unknown=$((unknown + 1)); failures+=$'\n'"  - $display"; continue ;;
        esac
        if counts="$(command_exec awk '
            # 기본 옵션을 클라이언트 뒤에 다시 적으면 앞의 값에 더해진다.
            # 기본 옵션 바로 뒤에 이어 적은 기본 옵션은 exportfs가 호스트 이름으로 읽어 버린다.
            function add(text) {
                if (follows) { follows=0; return }
                defaults=defaults "," substr(text, 2); follows=1
            }
            # 모든 주소를 뜻하는 클라이언트면 1이다. 넷마스크가 0이면 앞의 주소와 상관없이 모든 주소다.
            function everyone(client) {
                return client == "*" || client == "" || client ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+\/(0|0[.]0[.]0[.]0)$/ || client ~ /^\[?[0-9A-Fa-f]*:[0-9A-Fa-f:]*\]?\/0$/
            }
            # 같은 경로와 클라이언트를 다시 적으면 처음 적은 것만 적용된다.
            function repeated(client) { return path != "" && seen[path, client]++ }
            # 기본 옵션과 클라이언트 옵션을 합쳐 sec=이 있는데 sys·none이 없으면 Kerberos 인증이 필요한 공유다.
            function kerberos(text, own,    n, k, item) {
                n=split(text "," own, item, /[,()]/)
                own=0
                for (k=1; k<=n; k++) if (item[k] ~ /^-?sec=/) {
                    if (item[k] ~ /[=:](sys|none|null|unix)(:|$)/) return 0
                    own=1
                }
                return own
            }
            # exportfs는 모르는 옵션이나 괄호 오류가 있는 행부터 그 파일의 나머지를 공유하지 않는다.
            # 버전에 따라 다른 옵션(rdirplus, reexport, xprtsec 등)도 공유된다고 단정하지 않는다.
            function invalid(field,    n, k, item) {
                if (field ~ /^-/) field=substr(field, 2)
                else if (field !~ /[()]/) return 0
                else if (field !~ /^[^()]*[(][^()]*[)]$/) return 1
                else { sub(/^[^(]*[(]/, "", field); sub(/[)]$/, "", field) }
                sub(/,$/, "", field)
                n=split(field, item, /,/)
                for (k=1; k<=n; k++)
                    if (item[k] !~ /^(r[ow]|(in)?secure(_locks)?|a?sync|(no)?hide|(no)?crossmnt|(no_)?(wdelay|root_squash|all_squash|subtree_check|auth_nlm|acl|pnfs)|security_label|mp|mountpoint|(mp|mountpoint|fsid|refer|replicas)=.+|anon[ug]id=-?[0-9]+|squash_[ug]ids=[0-9-]+|sec=(sys|unix|none|null|krb5[ip]?)(:(sys|unix|none|null|krb5[ip]?))*)$/) return 1
                return 0
            }
            # 경로 안의 공백을 필드 구분자로 세지 않는다.
            { quoted="" }
            !carry && match($0, /^"\/[^"\\]*"/) {
                quoted=substr($0, 2, RLENGTH-2)
                rest=substr($0, RLENGTH+1)
                sub(/[ \t]#.*/, "", rest)
                if (quoted !~ /[ \t]$/ && rest ~ /^([ \t]|$)/ && rest !~ /["\\]/) $0="/" rest
                else quoted=""
            }
            { sub(/(^|[[:space:]])#.*/, ""); continued=carry; carry=($0 ~ /\\[[:space:]]*$/) }
            NF == 0 { next }
            { rows++ }
            !continued { defaults=""; follows=0; path=($1 ~ /["\\]/ ? "" : $1) }
            quoted != "" { path=quoted }
            /["\\]/ {
                # 이어지는 행에는 앞 행의 기본 옵션과 오류가 그대로 적용된다.
                for (i=(continued ? 1 : 2); i<=NF; i++) {
                    if (invalid($i)) stopped=1
                    if ($i ~ /^-/) { add($i); continue }
                    if ($i == "\\" && i == NF) continue
                    follows=0; client=$i; sub(/[(].*$/, "", client)
                    if ($i !~ /["\\]/ && everyone(client) && kerberos(defaults, $i)) repeated(client)
                }
                unknown++; print "unknown", NR; next
            }
            {
                clients=0; found=0; malformed=0
                for (i=(continued ? 1 : 2); i<=NF; i++) {
                    if (invalid($i)) malformed=1
                    if ($i ~ /^-/) { add($i); continue }
                    clients++; follows=0
                    client=$i
                    sub(/[(].*$/, "", client)
                    if (everyone(client)) {
                        if (repeated(client)) { print "repeated", NR, i; continue }
                        broad++
                        if (kerberos(defaults, $i)) print "kerberos", NR, i
                        else { found++; print (client == "" ? "nohost" : "broad"), NR, i }
                    }
                    if ($i ~ /[(,](no_root_squash|insecure)([,)]|$)/) {
                        unsafe++
                        opt=($i ~ /[(,]no_root_squash([,)]|$)/ ? "no_root_squash" : "")
                        if ($i ~ /[(,]insecure([,)]|$)/) opt=opt (opt ? "," : "") "insecure"
                        print "option", NR, i, opt
                    }
                }
                if (!continued && !clients && $1 ~ /^\//) {
                    if (repeated("")) { print "repeated", NR, 1; next }
                    broad++
                    if (kerberos(defaults, "")) print "kerberos", NR, 1
                    else { found++; print "missing", NR }
                }
                if (malformed) { stopped=1; unknown++; print "malformed", NR }
                if (!stopped) { open+=found; if (found) print "open", NR, found, path }
            }
            END { printf "%d:%d:%d:%d:%d", rows, broad, unsafe, unknown, open }
        ' "$file" 2>/dev/null)" &&
           [[ "${counts##*$'\n'}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            rows=$((rows + BASH_REMATCH[1]))
            unrestricted=$((unrestricted + BASH_REMATCH[2]))
            unsafe_options=$((unsafe_options + BASH_REMATCH[3]))
            unknown=$((unknown + BASH_REMATCH[4]))
            open_shares=$((open_shares + BASH_REMATCH[5]))
            (( BASH_REMATCH[1] == 0 )) || shares+=$'\n'"  - $display (${BASH_REMATCH[1]}행)"
            while read -r tag line column option; do
                detail=$'\n'"  - $display:$line"
                case "$tag" in
                    missing) broad+="$detail (클라이언트 미지정)" ;;
                    broad) broad+="$detail (필드 $column)" ;;
                    nohost) broad+="$detail (필드 $column, 옵션 앞에 클라이언트 없음)" ;;
                    kerberos) broad+="$detail (필드 $column, Kerberos 인증 필요)" ;;
                    option) options+="$detail (필드 $column, $option)" ;;
                    repeated) broad+="$detail (필드 $column, 앞에 같은 공유가 있어 적용되지 않음)" ;;
                    open)
                        # 폴더가 없으면 공유되지 않는다. 상위 폴더를 볼 수 없으면 있는 것으로 본다.
                        if [[ "$option" == /* && ! -e "$option" && ! -L "$option" ]]; then
                            while [[ ! -e "$option" ]]; do option="${option%/*}"; option="${option:-/}"; done
                            [[ ! -x "$option" ]] || { open_shares=$((open_shares - column)); broad+="$detail (공유할 폴더 없음)"; }
                        fi ;;
                    unknown) failures+="$detail" ;;
                    malformed) failures+="$detail (옵션 확인 필요, 이 행부터 공유되지 않을 수 있음)" ;;
                esac
            done <<< "$counts"
        else
            unknown=$((unknown + 1))
            failures+=$'\n'"  - $display"
        fi
    done
    local ganesha_config="/etc/ganesha/ganesha.conf" ganesha_evidence="" ganesha_present=0
    if [[ -e "$ganesha_config" || -L "$ganesha_config" ]]; then
        ganesha_present=1
        audit_linux_root_file "$ganesha_config" 0644
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한\ ([0-7]+)$ ]] &&
            (( (8#${BASH_REMATCH[1]} & ~8#644) == 0 )); then
            diagnosis_result="GOOD"
        fi
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1))
                permissions+=$'\n'"  - ${command_result#- }" ;;
            MANUAL) unknown=$((unknown + 1)); failures+=$'\n'"  - $ganesha_config" ;;
        esac
        ganesha_evidence=" / NFS-Ganesha 기본 설정 파일 확인, 공유·클라이언트 정책은 추가 대조 필요"
    fi

    local exports active_exports
    if command -v dbus-send >/dev/null 2>&1 &&
       exports="$(command_exec LC_ALL=C dbus-send --system --print-reply \
           --dest=org.ganesha.nfsd /org/ganesha/nfsd/ExportMgr \
           org.ganesha.nfsd.exportmgr.ShowExports 2>/dev/null)" &&
       active_exports="$(awk '
           /^[[:space:]]*uint16[[:space:]]+[0-9]+[[:space:]]*$/ && $2 > 0 { count++ }
           END { print count+0 }
       ' <<< "$exports")"; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 ${active_exports}개"
    elif [[ -n "$ganesha_evidence" ]]; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 조회 불가"
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="활성 NFS 공유의 클라이언트 제한과 권한을 기관 승인 목록에 대조하세요."
    printf -v command_result -- '- %s: %s\n' "공유 설정" "${rows}행$shares" "전체 허용 또는 클라이언트 미지정" "${unrestricted}건$broad" \
        "no_root_squash·insecure 옵션" "${unsafe_options}건$options" "설정 파일 권한 기준 미충족" "${bad_permissions}건$permissions" \
        "추가 확인 필요" "${unknown}건$failures"
    command_result="${command_result%$'\n'}${directory_evidence}"
    if (( ganesha_present )); then
        command_result+=$'\n'"- NFS-Ganesha 설정(${ganesha_config}): 파일 있음 (공유·클라이언트 정책은 추가 대조 필요)"
    fi
    if [[ -n "${active_exports:-}" ]]; then
        command_result+=$'\n'"- NFS-Ganesha 실행 공유: ${active_exports}개"
    elif [[ -n "$ganesha_evidence" ]]; then
        command_result+=$'\n'"- NFS-Ganesha 실행 공유: 확인 불가 (D-Bus 조회 실패)"
    fi
    # NFS-Ganesha는 /etc/exports를 읽지 않으므로 이 파일의 공유를 실제 공유로 보지 않는다.
    if (( open_shares > 0 )) && [[ ! "$ganesha_evidence" =~ 실행\ 공유\ [0-9]+개 ]] &&
        ! LC_ALL=C grep -qs '^ganesha[.]nfsd' /proc/[0-9]*/comm; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="모든 서버에 열린 NFS 공유가 있습니다. 접근할 클라이언트를 지정하세요."
    fi
    if (( bad_permissions > 0 )); then
        inspection_summary="기본 NFS 설정 파일 중 0644 권한 기준을 벗어난 파일이 있습니다.$([[ "$diagnosis_result" != VULNERABLE ]] || printf ' 모든 서버에 열린 공유도 있습니다.')"
        diagnosis_result="VULNERABLE"
        status="취약"
    fi

    local service_state="" service_evidence=""
    read_linux_service_state nfs
    if [[ "$ganesha_evidence" =~ 실행\ 공유\ [0-9]+개 ]]; then
        service_state=running
        service_evidence="- 서비스 상태: 실행 중 (NFS-Ganesha D-Bus 응답 확인)"
    fi
    apply_linux_service_state NFS

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
