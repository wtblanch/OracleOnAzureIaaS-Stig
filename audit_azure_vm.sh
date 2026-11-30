#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/stig_audit_lib.sh
source "$SCRIPT_DIR/lib/stig_audit_lib.sh"

OUTPUT_DIR="${STIG_OUTPUT_DIR:-$PWD/stig-reports}"
OS_RELEASE_FILE="${STIG_OS_RELEASE_FILE:-/etc/os-release}"

usage() {
    cat <<EOF
Usage: $0 [--output-dir DIRECTORY] [--skip-database]

Runs a read-only guest OS, Oracle Database, and Azure control-plane review.
No changes or remediation are performed.

Environment:
  ORACLE_HOME             Oracle software home; SQL*Plus is run from this path.
  STIG_ORACLE_CONNECT     SQL*Plus connect string (default: / as sysdba; prefer OS auth).
  STIG_SQLPLUS            Explicit SQL*Plus path.
  STIG_AUDIT_ROOT         Read-only test/filesystem prefix for local checks.
  STIG_OS_RELEASE_FILE    Alternate os-release path.
  STIG_SYSTEMCTL          Alternate systemctl-compatible command, for tests.
EOF
}

skip_database=0
while (( $# )); do
    case "$1" in
        --output-dir)
            [[ $# -ge 2 ]] || { usage >&2; exit 3; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --skip-database)
            skip_database=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 3
            ;;
    esac
done

os_value() {
    awk -F= -v key="$1" '$1 == key { value=substr($0, index($0, "=") + 1); gsub(/^"|"$/, "", value); print value; exit }' "$OS_RELEASE_FILE" 2>/dev/null
}

mkdir -p "$OUTPUT_DIR" || { printf 'Cannot create output directory: %s\n' "$OUTPUT_DIR" >&2; exit 3; }
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
STIG_RECORD_FILE="$OUTPUT_DIR/.stig-audit-$RUN_ID.tsv"
: > "$STIG_RECORD_FILE" || exit 3
export STIG_RECORD_FILE

os_id="$(os_value ID)"
os_version="$(os_value VERSION_ID)"
case "$os_id" in
    ol|oracle)
        bash "$SCRIPT_DIR/stig_oracle_azure.sh" "$STIG_RECORD_FILE"
        ;;
    rhel|redhat)
        bash "$SCRIPT_DIR/stig_rhel_azure.sh" "$STIG_RECORD_FILE"
        ;;
    *)
        audit_record "Guest OS" "OS-DETECTION" "Supported Linux STIGs" "N/A" \
            "Detect supported Oracle Linux or RHEL environment" "High" "Error" \
            "Detected ID=${os_id:-missing}; supported values are ol/oracle and rhel/redhat." \
            "Run this audit on a supported Oracle Linux 8 or RHEL 8/9 guest." "applicability" \
            "https://public.cyber.mil/stigs/downloads/"
        ;;
esac

oracle_details="Oracle not requested"
if (( skip_database == 0 )); then
    bash "$SCRIPT_DIR/stig_oracle_database.sh" "$STIG_RECORD_FILE"
    oracle_details="ORACLE_HOME=configured; SQL*Plus read-only query attempted"
    if [[ -z "${ORACLE_HOME:-}" && -z "${STIG_SQLPLUS:-}" ]]; then
        oracle_details="No Oracle client environment detected"
    else
        db_version="$(awk -F '\t' '$2 == "DB-VERSION" { print $8; exit }' "$STIG_RECORD_FILE")"
        [[ -n "$db_version" ]] && oracle_details="$db_version"
    fi
else
    oracle_details="Database checks skipped by operator"
fi

bash "$SCRIPT_DIR/stig_azure_platform.sh" "$STIG_RECORD_FILE"

mapfile -t report_paths < <(audit_write_reports "$OUTPUT_DIR" "$RUN_ID" \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$os_id" "$os_version" \
    "$oracle_details" "read-only audit")
printf 'Reports generated:\n'
printf '  %s\n' "${report_paths[@]}"
printf 'Exit semantics: 0=no Fail/Error; 1=Fail present; 2=Error present; 3=invocation error.\n'

exit_code="$(audit_exit_code)"
rm -f "$STIG_RECORD_FILE"
exit "$exit_code"
