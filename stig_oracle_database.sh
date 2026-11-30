#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/stig_audit_lib.sh
source "$SCRIPT_DIR/lib/stig_audit_lib.sh"

SOURCE_URL="https://public.cyber.mil/stigs/downloads/"
BENCHMARK="Oracle Database 19c STIG"
BENCHMARK_VERSION="V1R6"
RECORD_FILE="${1:-${STIG_RECORD_FILE:-}}"
SQLPLUS="${STIG_SQLPLUS:-${ORACLE_HOME:+$ORACLE_HOME/bin/sqlplus}}"
CONNECT_STRING="${STIG_ORACLE_CONNECT:-/ as sysdba}"

record_db_result() {
    audit_record "Oracle Database" "$1" "$BENCHMARK" "$BENCHMARK_VERSION" "$2" "$3" \
        "$4" "$5" "$6" "$7" "$SOURCE_URL"
}

run_database_audit() {
    local query_output
    if [[ -z "$SQLPLUS" || ! -x "$SQLPLUS" ]]; then
        record_db_result "DB-PREREQ" "Oracle Database audit connection" "High" "Error" \
            "SQL*Plus is unavailable; ORACLE_HOME/bin/sqlplus was not found." \
            "Run as the Oracle software owner with ORACLE_HOME set or provide STIG_SQLPLUS to a read-only-capable SQL*Plus." "automated"
        record_db_result "V-270502" "Oracle Database must capture audit data" "Medium" "Error" \
            "Audit query was not executed because SQL*Plus was unavailable." "Restore the Oracle client environment and rerun." "automated"
        return
    fi

    if ! query_output="$(
        "$SQLPLUS" -S "$CONNECT_STRING" 2>&1 <<'SQL'
WHENEVER SQLERROR EXIT 127
SET PAGESIZE 0 FEEDBACK OFF VERIFY OFF ECHO OFF TRIMSPOOL ON HEADING OFF LINESIZE 500
SELECT 'DB_VERSION|' || banner_full FROM v$version WHERE banner_full LIKE 'Oracle Database%';
SELECT 'AUDIT_TRAIL|' || value FROM v$parameter WHERE name='audit_trail';
SELECT 'AUDIT_SYS_OPERATIONS|' || value FROM v$parameter WHERE name='audit_sys_operations';
SELECT 'REMOTE_LOGIN_PASSWORDFILE|' || value FROM v$parameter WHERE name='remote_login_passwordfile';
SELECT 'FAILED_LOGIN_ATTEMPTS|' || profile || '|' || limit FROM dba_profiles WHERE resource_name='FAILED_LOGIN_ATTEMPTS' ORDER BY profile;
SELECT 'SESSIONS_PER_USER|' || profile || '|' || limit FROM dba_profiles WHERE resource_name='SESSIONS_PER_USER' ORDER BY profile;
SELECT 'UNIFIED_AUDIT_SYS|' || COUNT(*) FROM audit_unified_enabled_policies WHERE entity_name='SYS';
EXIT
SQL
    )"; then
        local safe_error="${query_output%%$'\n'*}"
        safe_error="$(audit_sanitize "${safe_error:0:240}")"
        record_db_result "DB-CONNECTION" "Oracle Database read-only audit connection" "High" "Error" \
            "Read-only audit query failed: $safe_error" \
            "Use OS authentication as an authorized audit account and verify connect privileges; do not place passwords in command arguments." "automated"
        return
    fi

    local database_version audit_trail audit_sys_operations remote_login_password unified_audit_sys failed_profile_bad session_profiles
    database_version="$(awk -F'|' '$1=="DB_VERSION" {sub(/\r$/, "", $2); print $2; exit}' <<<"$query_output")"
    if [[ "$database_version" != *" 19c "* && "$database_version" != *" 19."* ]]; then
        record_db_result "DB-VERSION" "Applicable Oracle Database STIG" "High" "Not Applicable" \
            "Detected ${database_version:-unknown Oracle Database version}; the implemented database profile is Oracle Database 19c." \
            "Select and verify the current official DISA benchmark for this database version; do not reuse the 19c profile." "applicability"
        return
    fi
    record_db_result "DB-VERSION" "Oracle Database 19c applicability" "High" "Pass" \
        "Detected Oracle Database version: $database_version." \
        "Retain the database-version evidence with the report and verify patch-level support separately." "applicability"

    audit_trail="$(awk -F'|' '$1=="AUDIT_TRAIL" {print toupper($2); exit}' <<<"$query_output")"
    audit_sys_operations="$(awk -F'|' '$1=="AUDIT_SYS_OPERATIONS" {print toupper($2); exit}' <<<"$query_output")"
    remote_login_password="$(awk -F'|' '$1=="REMOTE_LOGIN_PASSWORDFILE" {print toupper($2); exit}' <<<"$query_output")"
    unified_audit_sys="$(awk -F'|' '$1=="UNIFIED_AUDIT_SYS" {print $2; exit}' <<<"$query_output")"

    if [[ -n "$audit_trail" && "$audit_trail" != "NONE" ]]; then
        record_db_result "V-270502" "Oracle Database must capture audit data" "Medium" "Pass" \
            "AUDIT_TRAIL=$audit_trail." "Retain an approved database, OS, or extended audit destination." "automated"
    elif [[ -z "$audit_trail" ]]; then
        record_db_result "V-270502" "Oracle Database must capture audit data" "Medium" "Error" \
            "AUDIT_TRAIL was not returned by the read-only query." "Verify dictionary visibility and rerun with an authorized audit account." "automated"
    else
        record_db_result "V-270502" "Oracle Database must capture audit data" "Medium" "Fail" \
            "AUDIT_TRAIL=NONE." "Configure a site-approved AUDIT_TRAIL destination and protect the resulting audit records." "automated"
    fi

    if [[ "$audit_sys_operations" == "TRUE" ]] || [[ "${unified_audit_sys:-0}" =~ ^[1-9][0-9]*$ ]]; then
        record_db_result "V-270540" "Audit actions taken by SYS" "Medium" "Pass" \
            "Standard audit AUDIT_SYS_OPERATIONS=$audit_sys_operations; unified SYS policy count=${unified_audit_sys:-0}." \
            "Retain SYS auditing under the database audit architecture." "automated"
    else
        record_db_result "V-270540" "Audit actions taken by SYS" "Medium" "Fail" \
            "AUDIT_SYS_OPERATIONS=$audit_sys_operations and unified SYS policy count=${unified_audit_sys:-unknown}." \
            "Enable appropriate standard or unified auditing for SYS actions." "automated"
    fi

    if [[ "$remote_login_password" == "EXCLUSIVE" || "$remote_login_password" == "NONE" ]]; then
        record_db_result "V-270526" "Protect password file and restrict REMOTE_LOGIN_PASSWORDFILE" "Medium" "Pass" \
            "REMOTE_LOGIN_PASSWORDFILE=$remote_login_password." \
            "Confirm the password file remains owner-restricted outside this parameter check." "automated"
    elif [[ -z "$remote_login_password" ]]; then
        record_db_result "V-270526" "Protect password file and restrict REMOTE_LOGIN_PASSWORDFILE" "Medium" "Error" \
            "REMOTE_LOGIN_PASSWORDFILE was not returned." "Verify v$parameter visibility and password-file location." "automated"
    else
        record_db_result "V-270526" "Protect password file and restrict REMOTE_LOGIN_PASSWORDFILE" "Medium" "Fail" \
            "REMOTE_LOGIN_PASSWORDFILE=$remote_login_password." \
            "Use EXCLUSIVE or NONE where consistent with the approved Oracle architecture." "automated"
    fi

    failed_profile_bad="$(awk -F'|' '$1=="FAILED_LOGIN_ATTEMPTS" && ($3 == "UNLIMITED" || $3+0 > 3) {print $2 "=" $3}' <<<"$query_output" | paste -sd, -)"
    if [[ -z "$(awk -F'|' '$1=="FAILED_LOGIN_ATTEMPTS" {found=1} END {if(found) print "yes"}' <<<"$query_output")" ]]; then
        record_db_result "V-270550" "Limit failed login attempts to three or fewer" "Medium" "Error" \
            "No FAILED_LOGIN_ATTEMPTS profile values were returned." \
            "Verify DBA profile visibility and rerun the read-only query." "automated"
    elif [[ -n "$failed_profile_bad" ]]; then
        record_db_result "V-270550" "Limit failed login attempts to three or fewer" "Medium" "Fail" \
            "Profiles above three: $failed_profile_bad." \
            "Set affected profiles FAILED_LOGIN_ATTEMPTS to 3 or less after DBA impact review." "automated"
    else
        record_db_result "V-270550" "Limit failed login attempts to three or fewer" "Medium" "Pass" \
            "No returned profile exceeded three failed attempts." \
            "Retain the approved profile limit and review any DEFAULT/derived profiles." "automated"
    fi

    session_profiles="$(awk -F'|' '$1=="SESSIONS_PER_USER" {print $2 "=" $3}' <<<"$query_output" | paste -sd, -)"
    record_db_result "V-270495" "Limit concurrent sessions for each system account" "Medium" "Manual Review" \
        "Observed profile limits: ${session_profiles:-no rows returned}; organization-defined limit was not supplied." \
        "Compare each account's assigned profile with the approved organization-defined session limit." "manual"

    record_db_result "V-270499" "Integrate with an organization-level authentication mechanism" "High" "Manual Review" \
        "Database output alone cannot prove enterprise identity integration." \
        "Provide identity-provider integration and account-lifecycle evidence." "manual"
    record_db_result "V-270500" "Enforce approved authorizations for logical access" "High" "Manual Review" \
        "Role, grant, and object authorization review requires site policy and ownership context." \
        "Review users, roles, grants, and Database Vault or compensating controls against the authorization baseline." "manual"
    record_db_result "V-270504" "Audit logon attempts" "Medium" "Manual Review" \
        "Enabled audit policy contents and organizational audit scope require DBA review." \
        "Provide evidence that successful and unsuccessful logons are captured as approved." "manual"
    record_db_result "V-270558" "Restrict ports, protocols, and services per the PPSM CAL" "Medium" "Manual Review" \
        "Listener and network exposure were not inferred from database dictionary views." \
        "Review listener.ora, sqlnet.ora, OS listening ports, NSGs, and the approved PPSM allow list." "manual"
    record_db_result "V-270569" "Use FIPS-validated cryptography for authentication mechanisms" "High" "Manual Review" \
        "FIPS scope depends on deployment products and the approved cryptographic boundary." \
        "Provide Oracle fips.ora/configuration and enterprise cryptographic validation evidence." "manual"
}

record_was_explicit=0
if [[ -z "$RECORD_FILE" ]]; then
    OUTPUT_DIR="${STIG_OUTPUT_DIR:-$PWD/stig-reports}"
    mkdir -p "$OUTPUT_DIR"
    RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
    RECORD_FILE="$OUTPUT_DIR/.stig-audit-$RUN_ID.tsv"
    STIG_RECORD_FILE="$RECORD_FILE"
    : > "$RECORD_FILE"
else
    STIG_RECORD_FILE="$RECORD_FILE"
    record_was_explicit=1
fi

run_database_audit

if (( record_was_explicit == 0 )); then
    local_oracle="not available"
    [[ -n "${ORACLE_HOME:-}" ]] && local_oracle="configured"
    audit_write_reports "$OUTPUT_DIR" "$RUN_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$(hostname)" "$(awk -F= '$1=="ID" {gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null)" \
        "$(awk -F= '$1=="VERSION_ID" {gsub(/"/,"",$2); print $2}' /etc/os-release 2>/dev/null)" \
        "ORACLE_HOME=$local_oracle" "read-only"
    code="$(audit_exit_code)"
    rm -f "$RECORD_FILE"
    exit "$code"
fi
