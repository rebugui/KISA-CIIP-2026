#!/bin/bash
# KISA CIIP 2026 | Altibase | D-11 | 시스템 테이블 접근 제한
# system_table_access_inventory.sql을 읽기 전용으로 실행하고 보호 대상과 공개용 뷰를 구분합니다.
# 보호 대상의 소유권, 직접 권한, 상속 역할 및 시스템 권한으로 유효 접근 주체를 확인합니다.
# 검토가 끝난 경우 증적에 CIIP:D11:COUNT:<행 수>:END와
# CIIP:D11:ACCOUNT:<접근 주체>:END를 기록합니다. 주체별로 한 행을 사용합니다.
# 승인 관리자 파일에는 같은 이름 체계로 한 줄에 한 계정을 기록합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_account_inventory.sh"

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

diagnose_dbms_account_inventory "${CIIP_ALTIBASE_SYSTEM_TABLE_ACCESS_EVIDENCE:-}" \
    "${CIIP_ALTIBASE_SYSTEM_TABLE_APPROVED_ADMINS:-}"
