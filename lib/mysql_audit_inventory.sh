#!/bin/bash
# Return only audit capability flags and log destination type.

source "${LIB_DIR}/mysql_catalog.sh"

collect_mysql_audit_inventory() {
    run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "
        SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
                       WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
               @@GLOBAL.log_output,
               IF(@@GLOBAL.sql_log_off, 1, 0)
    " 2>/dev/null
}
