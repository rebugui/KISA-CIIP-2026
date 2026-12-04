#!/bin/bash
# KISA CIIP 2026 | Altibase | D-01 | 기본 계정 초기 비밀번호
# default_account_status.sql과 설치 기본 계정 목록 및 비밀번호 변경 기록을 대조합니다.
# CIIP:D01:COUNT:<행 수>:END 뒤에 CIIP:D01:<상태>:<계정명>:END를 기록합니다.
# 영구 잠금은 LOCKED, 초기 비밀번호 변경 확인은 CHANGED, 잠기지 않은 초기
# 비밀번호 사용 확인은 UNCHANGED, 증적 부족 또는 일시 잠금은 UNKNOWN입니다.
# 계정별 한 행을 사용하고 모든 설치 기본 계정과 SYS를 포함합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_default_accounts.sh"

ITEM_ID="D-01"
ITEM_NAME="기본 계정의 비밀번호, 정책 등을 변경하여 사용"
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

diagnose_dbms_default_accounts "${CIIP_ALTIBASE_DEFAULT_ACCOUNT_EVIDENCE:-}" SYSTEM_
