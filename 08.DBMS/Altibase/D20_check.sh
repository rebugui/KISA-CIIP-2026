#!/bin/bash
# KISA CIIP 2026 | Altibase | D-20 | 객체 소유자 제한
# 전체 카탈로그에서 object_owner_inventory.sql을 실행한 결과를 사용합니다.
# 승인 소유자 파일에 계정명을 한 줄에 하나씩 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_account_inventory.sh"

ITEM_ID="D-20"
ITEM_NAME="인가되지 않은 Object Owner의 제한"
GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"

diagnose_dbms_account_inventory "${CIIP_ALTIBASE_OBJECT_OWNER_EVIDENCE:-}" \
    "${CIIP_ALTIBASE_APPROVED_OBJECT_OWNERS:-}"
