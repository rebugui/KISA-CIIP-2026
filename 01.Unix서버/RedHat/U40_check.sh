#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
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

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    command_executed="stat -L -c '%u:%a:%U' ${file}"
    if [[ -f "$file" ]] &&
       metadata="$(stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="${file} 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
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

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    local file counts rows=0 unrestricted=0 unsafe_options=0 bad_permissions=0 unknown=0
    local directory_evidence=""
    if [[ ( -e /etc/exports.d || -L /etc/exports.d ) &&
          ( ! -d /etc/exports.d || ! -r /etc/exports.d || ! -x /etc/exports.d ) ]]; then
        unknown=$((unknown + 1))
        directory_evidence=" / /etc/exports.d 공유 설정 파일 목록 조회 불가"
    fi
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_linux_root_file "$file" 0644
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)); continue ;;
        esac
        if counts="$(awk '
            { sub(/#.*/, "") }
            NF == 0 { next }
            { rows++ }
            /["\\]/ { unknown++; next }
            {
                for (i=2; i<=NF; i++) {
                    client=$i
                    sub(/[(].*$/, "", client)
                    if (client == "*" || client == "0.0.0.0/0" || client == "::/0" || client == "") broad++
                    if ($i ~ /[(,](no_root_squash|insecure)([,)]|$)/) unsafe++
                }
            }
            END { printf "%d:%d:%d:%d", rows, broad, unsafe, unknown }
        ' "$file" 2>/dev/null)" &&
           [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            rows=$((rows + BASH_REMATCH[1]))
            unrestricted=$((unrestricted + BASH_REMATCH[2]))
            unsafe_options=$((unsafe_options + BASH_REMATCH[3]))
            unknown=$((unknown + BASH_REMATCH[4]))
        else
            unknown=$((unknown + 1))
        fi
    done
    local ganesha_config="/etc/ganesha/ganesha.conf" ganesha_evidence=""
    if [[ -e "$ganesha_config" || -L "$ganesha_config" ]]; then
        audit_linux_root_file "$ganesha_config" 0644
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        ganesha_evidence=" / NFS-Ganesha 기본 설정 파일 확인, 공유·클라이언트 정책은 추가 대조 필요"
    fi

    local exports active_exports
    if command -v dbus-send >/dev/null 2>&1 &&
       exports="$(LC_ALL=C dbus-send --system --print-reply --reply-timeout=2000 \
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
    command_result="공유 설정 ${rows}행, 전체 허용 또는 클라이언트 미지정 옵션 ${unrestricted}건, no_root_squash·insecure ${unsafe_options}건, 권한 기준 미충족 ${bad_permissions}건, 추가 확인 ${unknown}건${directory_evidence}${ganesha_evidence}"
    command_executed="기본 NFS exports 접근 설정, 설정 권한 및 NFS-Ganesha D-Bus 공유 수 조회"
    if (( bad_permissions > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="기본 NFS 설정 파일 중 소유자 또는 0644 권한 기준을 벗어난 파일이 있습니다."
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
