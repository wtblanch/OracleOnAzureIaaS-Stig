#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/stig_audit_lib.sh
source "$SCRIPT_DIR/lib/stig_audit_lib.sh"

ROOT="${STIG_AUDIT_ROOT:-}"
OS_RELEASE_FILE="${STIG_OS_RELEASE_FILE:-$ROOT/etc/os-release}"
RECORD_FILE="${1:-${STIG_RECORD_FILE:-}}"
SOURCE_URL="https://public.cyber.mil/stigs/downloads/"

os_value() {
    awk -F= -v key="$1" '$1 == key { value=substr($0, index($0, "=") + 1); gsub(/^"|"$/, "", value); print value; exit }' "$OS_RELEASE_FILE" 2>/dev/null
}

file_has_nullok() {
    grep -Eiq '^[[:space:]]*[^#].*[[:space:]]nullok([[:space:]]|$)' "$1" 2>/dev/null
}

run_oracle_linux_audit() {
    local major="${1%%.*}" version="$1"
    local benchmark="Oracle Linux $major STIG" benchmark_version="V2R10"
    if [[ "$major" != 8 ]]; then
        audit_record "Guest OS" "OS-SUPPORT" "DISA Oracle Linux STIG" "unsupported" \
            "Supported Oracle Linux major version" "High" "Not Applicable" \
            "Oracle Linux $version is outside the explicit OL8 audit profile." \
            "Select and verify the current DISA Oracle Linux benchmark for this release." "manual" "$SOURCE_URL"
        return
    fi

    audit_record "Guest OS" "V-248521" "$benchmark" "$benchmark_version" \
        "OL 8 must be a vendor-supported release" "Medium" "Manual Review" \
        "Detected Oracle Linux ${version}; script version support does not prove vendor support dates." \
        "Verify the current minor release against Oracle's Premier/Extended Support policy." "manual" "$SOURCE_URL"

    audit_record "Guest OS" "V-248525" "$benchmark" "$benchmark_version" \
        "All OL 8 local disk partitions must implement cryptographic mechanisms" "Medium" "Manual Review" \
        "Guest-visible LUKS state cannot prove Azure managed-disk or host encryption." \
        "Correlate lsblk/blkid evidence with Azure disk encryption-at-host or approved control-plane evidence." "manual" "$SOURCE_URL"

    local ssh_effective root_login
    local sshd_cmd="${STIG_SSHD:-}"
    [[ -z "$sshd_cmd" ]] && sshd_cmd="$(command -v sshd 2>/dev/null || true)"
    ssh_effective="$([[ -n "$sshd_cmd" && -x "$sshd_cmd" ]] && "$sshd_cmd" -T 2>/dev/null || true)"
    root_login="$(awk 'tolower($1) == "permitrootlogin" {print tolower($2); exit}' <<<"$ssh_effective")"
    local ssh_status="Fail" ssh_evidence="Effective PermitRootLogin=${root_login:-missing}."
    if [[ "$root_login" == "no" ]]; then
        ssh_status="Pass"
        ssh_evidence="Effective sshd PermitRootLogin=no."
    elif [[ -z "$ssh_effective" ]]; then
        ssh_status="Error"
        ssh_evidence="sshd was unavailable or its effective configuration could not be read."
    fi
    audit_record "Guest OS" "V-248613" "$benchmark" "$benchmark_version" \
        "OL 8 must not permit direct root SSH logons" "Medium" "$ssh_status" "$ssh_evidence" \
        "Set effective PermitRootLogin no and validate sshd configuration before reload." "automated" "$SOURCE_URL"

    local empty_password ssh_empty
    ssh_empty="$(awk 'tolower($1) == "permitemptypasswords" {print tolower($2); exit}' <<<"$ssh_effective")"
    empty_password="$ssh_empty"
    [[ "$empty_password" == "" ]] && empty_password="missing/default"
    if [[ "$ssh_empty" == "no" ]]; then
        audit_record "Guest OS" "V-248714" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow accounts configured with blank or null passwords" "High" "Pass" \
            "Effective PermitEmptyPasswords=no." \
            "Keep SSH empty passwords disabled." "automated" "$SOURCE_URL"
    elif [[ -z "$ssh_effective" ]]; then
        audit_record "Guest OS" "V-248714" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow accounts configured with blank or null passwords" "High" "Error" \
            "Effective SSH configuration is unavailable." \
            "Install/recover SSH or run with sufficient privilege." "automated" "$SOURCE_URL"
    else
        audit_record "Guest OS" "V-248714" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow accounts configured with blank or null passwords" "High" "Fail" \
            "Effective PermitEmptyPasswords=$empty_password." \
            "Set PermitEmptyPasswords no and validate the effective sshd configuration." "automated" "$SOURCE_URL"
    fi

    if [[ ! -e "$ROOT/etc/pam.d/system-auth" ]]; then
        audit_record "Guest OS" "V-248715" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow blank or null passwords in system-auth" "High" "Error" \
            "/etc/pam.d/system-auth is unavailable." \
            "Restore the vendor PAM stack and rerun the audit." "automated" "$SOURCE_URL"
    elif file_has_nullok "$ROOT/etc/pam.d/system-auth"; then
        audit_record "Guest OS" "V-248715" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow blank or null passwords in system-auth" "High" "Fail" \
            "An active nullok directive was found in system-auth." \
            "Remove nullok using the approved authselect profile." "automated" "$SOURCE_URL"
    else
        audit_record "Guest OS" "V-248715" "$benchmark" "$benchmark_version" \
            "OL 8 must not allow blank or null passwords in system-auth" "High" "Pass" \
            "No active nullok directive found in system-auth." \
            "Keep null passwords disabled through authselect." "automated" "$SOURCE_URL"
    fi

    local audit_dir="$ROOT/var/log/audit"
    if [[ -d "$audit_dir" ]]; then
        local mode
        mode="$(stat -c '%a' "$audit_dir" 2>/dev/null || true)"
        if [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( 10#$mode <= 700 )); then
            audit_record "Guest OS" "V-248737" "$benchmark" "$benchmark_version" \
                "OL 8 audit log directory must be mode 0700 or less permissive" "Medium" "Pass" \
                "Audit log directory mode=$mode." \
                "Retain restrictive ownership and mode." "automated" "$SOURCE_URL"
        else
            audit_record "Guest OS" "V-248737" "$benchmark" "$benchmark_version" \
                "OL 8 audit log directory must be mode 0700 or less permissive" "Medium" "Fail" \
                "Audit log directory mode=${mode:-unknown}." \
                "Set the audit log directory to mode 0700 or less permissive." "automated" "$SOURCE_URL"
        fi
    else
        audit_record "Guest OS" "V-248737" "$benchmark" "$benchmark_version" \
            "OL 8 audit log directory must be mode 0700 or less permissive" "Medium" "Error" \
            "/var/log/audit is unavailable." \
            "Install and start auditd or document the configured audit log destination." "automated" "$SOURCE_URL"
    fi
}

record_was_explicit=0
if [[ -z "$RECORD_FILE" ]]; then
    OUTPUT_DIR="${STIG_OUTPUT_DIR:-$PWD/stig-reports}"
    mkdir -p "$OUTPUT_DIR"
    RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
    RECORD_FILE="$OUTPUT_DIR/.stig-audit-$RUN_ID.tsv"
    STIG_RECORD_FILE="$RECORD_FILE"
else
    STIG_RECORD_FILE="$RECORD_FILE"
    record_was_explicit=1
fi
if (( record_was_explicit == 0 )); then
    : > "$RECORD_FILE" 2>/dev/null || { printf 'Cannot create record file: %s\n' "$RECORD_FILE" >&2; exit 3; }
else
    [[ -f "$RECORD_FILE" ]] || { printf 'Record file does not exist: %s\n' "$RECORD_FILE" >&2; exit 3; }
fi

os_id="$(os_value ID)"
os_version="$(os_value VERSION_ID)"
if [[ "$os_id" != "ol" && "$os_id" != "oracle" ]]; then
    audit_record "Guest OS" "OS-IDENTITY" "DISA Oracle Linux STIG" "N/A" \
        "Oracle Linux applicability" "High" "Not Applicable" \
        "Detected ID=$os_id, expected ol." "Run stig_rhel_azure.sh on RHEL." "applicability" "$SOURCE_URL"
else
    run_oracle_linux_audit "$os_version"
fi

if (( record_was_explicit == 0 )); then
    audit_write_reports "$OUTPUT_DIR" "$RUN_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$(hostname)" "$os_id" "$os_version" "not checked" "read-only"
    code="$(audit_exit_code)"
    rm -f "$RECORD_FILE"
    exit "$code"
fi
