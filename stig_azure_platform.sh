#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/stig_audit_lib.sh
source "$SCRIPT_DIR/lib/stig_audit_lib.sh"

RECORD_FILE="${1:-${STIG_RECORD_FILE:-}}"
SOURCE_URL="https://learn.microsoft.com/azure/well-architected/oracle-iaas/optimize-security"
BENCHMARK="Microsoft Azure Oracle IaaS security guidance"
VERSION="reviewed 2026-11-30"

if [[ -z "$RECORD_FILE" ]]; then
    printf 'This component requires a shared record file; use audit_azure_vm.sh.\n' >&2
    exit 3
fi
STIG_RECORD_FILE="$RECORD_FILE"

audit_record "Azure control plane" "AZURE-IAAS-001" "$BENCHMARK" "$VERSION" \
    "Restrict VM administration with private access and JIT/Bastion" "N/A" "Manual Review" \
    "This guest-side run does not inspect subscriptions, NIC public IPs, NSGs, JIT, or Bastion." \
    "Attach ARM/portal evidence for private administration, approved SSH sources, and JIT/Bastion design." "manual" \
    "$SOURCE_URL"
audit_record "Azure control plane" "AZURE-IAAS-002" "$BENCHMARK" "$VERSION" \
    "Encrypt managed disks and evaluate guest-level encryption separately" "N/A" "Manual Review" \
    "Azure control-plane disk encryption cannot be attested from the guest." \
    "Attach managed-disk encryption and encryption-at-host settings; separately document OS/Oracle encryption requirements." "manual" \
    "$SOURCE_URL"
audit_record "Azure control plane" "AZURE-IAAS-003" "$BENCHMARK" "$VERSION" \
    "Configure NSGs and isolate the database subnet" "N/A" "Manual Review" \
    "Effective NSG, UDR, Azure Firewall, and subnet topology are outside the guest scope." \
    "Attach subnet and NIC effective-security-rules evidence with the approved application-to-database allow list." "manual" \
    "$SOURCE_URL"
audit_record "Azure control plane" "AZURE-IAAS-004" "$BENCHMARK" "$VERSION" \
    "Configure backup monitoring and security alerting" "N/A" "Manual Review" \
    "Backup vault policy and Defender/Monitor alert configuration are not visible from this guest-only audit." \
    "Attach backup protection, restore-test, Defender for Cloud, and alert-routing evidence." "manual" \
    "$SOURCE_URL"
