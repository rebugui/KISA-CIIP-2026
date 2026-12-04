#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-14 | 주요 설정 접근 권한
# http.m 등 실제 보호 대상의 절대 경로를 인수로 전달합니다.
# CIIP_WEBTOB_SERVICE_UID에 승인된 전용 서비스 계정의 숫자 UID를 지정합니다.
# CIIP_WEBTOB_SERVICE_GID에는 승인된 전용 그룹의 숫자 GID를 지정합니다.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/web_config_permissions.sh"

ITEM_ID="WEB-14"
ITEM_NAME="웹 서비스 경로 내 파일의 접근 통제"
GUIDELINE_PURPOSE="웹 서비스 경로의 파일들에 관리자를 제외한 일반 사용자의 파일 접근 권한을 제거함으로써 인가되지 않은 사용자가 허용되지 않는 파일에 접근하는 것을 차단하기 위함"
GUIDELINE_THREAT="웹 서비스 경로 파일에 비인가자가 접근 가능한 경우, 해당 파일의 수정 및 삭제로 인해 웹 서비스 운영 장애 및 계정 비밀번호 정보 등의 중요한 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여된 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리에 불필요한 접근 권한 제거 설정"

diagnose_web_config_permissions "${CIIP_WEBTOB_SERVICE_UID:-}" "${CIIP_WEBTOB_SERVICE_GID:-}" "$@"
