#!/bin/bash
# KISA CIIP 2026 | Altibase | D-06 | DB 계정 공유 여부
# account_inventory.sql로 전체 계정을 조회하고 접근 승인 및 실제 로그인 기록을 대조합니다.
# 사용 유형 증적은 헤더 없이 계정명<TAB>INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN 형식입니다.
# NON_INTERACTIVE는 사람의 로그인에 사용되지 않는 서비스 계정 또는 로그인 불가 계정입니다.
# 사용자 공유 여부를 증명할 수 없는 계정은 UNKNOWN으로 기록합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_account_sharing.sh"

ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정을 개별적으로 부여하여 사용"
GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

diagnose_dbms_account_sharing "${CIIP_ALTIBASE_ACCOUNT_EVIDENCE:-}" \
    "${CIIP_ALTIBASE_ACCOUNT_USAGE_EVIDENCE:-}" $'SYS\nSYSTEM_'
