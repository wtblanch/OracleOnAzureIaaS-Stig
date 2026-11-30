#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
printf '%s\n' "compliance_dashboard.sh is now a compatibility entry point; use audit_azure_vm.sh."
exec "$SCRIPT_DIR/audit_azure_vm.sh" "$@"
