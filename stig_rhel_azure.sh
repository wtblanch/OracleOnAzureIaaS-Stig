#!/usr/bin/env bash
set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/stig_audit_lib.sh
source "$SCRIPT_DIR/lib/stig_audit_lib.sh"

ROOT="${STIG_AUDIT_ROOT:-}"
OS_RELEASE_FILE="${STIG_OS_RELEASE_FILE:-$ROOT/etc/os-release}"
RECORD_FILE="${1:-${STIG_RECORD_FILE:-}}"

os_value() {
    awk -F= -v key="$1" '$1 == key { value=substr($0, index($0, "=") + 1); gsub(/^"|"$/, "", value); print value; exit }' "$OS_RELEASE_FILE" 2>/dev/null
}

service_state() {
    local service="$1"
    if [[ -n "${STIG_SYSTEMCTL:-}" ]]; then
        "$STIG_SYSTEMCTL" is-active "$service" 2>/dev/null
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl is-active "$service" 2>/dev/null
    else
        printf 'unavailable'
    fi
}

file_has_nullok() {
    grep -Eiq '^[[:space:]]*[^#].*[[:space:]]nullok([[:space:]]|$)' "$1" 2>/dev/null
}

run_rhel_audit() {
    local major="${1%%.*}" version="$1"
    local benchmark="Red Hat Enterprise Linux $major STIG"
    local benchmark_version source_url
    case "$major" in
        8) benchmark_version="V2R9" ;;
        9) benchmark_version="V2R10" ;;
        *)
            audit_record "Guest OS" "OS-SUPPORT" "DISA RHEL STIG" "unsupported" \
                "Supported RHEL major version" "High" "Not Applicable" \
                "RHEL $version is outside the supported audit profiles." \
                "Use the currently applicable DISA benchmark for this release." "manual" \
                "https://public.cyber.mil/stigs/downloads/"
            return
            ;;
    esac
    source_url="https://public.cyber.mil/stigs/downloads/"

    local ssh_effective
    local sshd_cmd="${STIG_SSHD:-}"
    [[ -z "$sshd_cmd" ]] && sshd_cmd="$(command -v sshd 2>/dev/null || true)"
    if [[ -n "$sshd_cmd" && -x "$sshd_cmd" ]]; then
        ssh_effective="$("$sshd_cmd" -T 2>/dev/null || true)"
    else
        ssh_effective=""
    fi
    local root_login
    root_login="$(awk 'tolower($1) == "permitrootlogin" {print tolower($2); exit}' <<<"$ssh_effective")"
    local root_id="V-230296"
    [[ "$major" == 9 ]] && root_id="V-257985"
    if [[ "$root_login" == "no" ]]; then
        audit_record "Guest OS" "$root_id" "$benchmark" "$benchmark_version" \
            "RHEL must not permit direct root SSH logons" "Medium" "Pass" \
            "Effective sshd PermitRootLogin=no." \
            "Keep direct root SSH login disabled and use named accounts with sudo." "automated" "$source_url"
    elif [[ -z "$ssh_effective" ]]; then
        audit_record "Guest OS" "$root_id" "$benchmark" "$benchmark_version" \
            "RHEL must not permit direct root SSH logons" "Medium" "Error" \
            "sshd was unavailable or its effective configuration could not be read." \
            "Install/recover the SSH server or run the audit with sufficient privileges." "automated" "$source_url"
    else
        audit_record "Guest OS" "$root_id" "$benchmark" "$benchmark_version" \
            "RHEL must not permit direct root SSH logons" "Medium" "Fail" \
            "Effective PermitRootLogin=${root_login:-missing}." \
            "Set PermitRootLogin no in the effective sshd configuration and validate before reload." "automated" "$source_url"
    fi

    local blank_id="V-244541"
    [[ "$major" == 9 ]] && blank_id="V-258094"
    local password_auth="$ROOT/etc/pam.d/password-auth"
    local system_auth="$ROOT/etc/pam.d/system-auth"
    if [[ "$major" == 8 && ! -e "$password_auth" ]] || [[ "$major" == 9 && ! -e "$password_auth" && ! -e "$system_auth" ]]; then
        audit_record "Guest OS" "$blank_id" "$benchmark" "$benchmark_version" \
            "RHEL must not allow blank or null passwords" "High" "Error" \
            "Expected PAM authentication file is unavailable." \
            "Restore the vendor PAM stack and rerun the audit." "automated" "$source_url"
    elif file_has_nullok "$password_auth" || file_has_nullok "$system_auth"; then
        audit_record "Guest OS" "$blank_id" "$benchmark" "$benchmark_version" \
            "RHEL must not allow blank or null passwords" "High" "Fail" \
            "The PAM stack contains nullok." \
            "Remove nullok using authselect/profile tooling; do not edit generated PAM files directly." "automated" "$source_url"
    else
        audit_record "Guest OS" "$blank_id" "$benchmark" "$benchmark_version" \
            "RHEL must not allow blank or null passwords" "High" "Pass" \
            "No active nullok directive found in password-auth/system-auth." \
            "Keep null passwords disabled through the selected authselect profile." "automated" "$source_url"
    fi

    if [[ "$major" == 8 ]]; then
        local space_left_action
        space_left_action="$(awk -F= '/^[[:space:]]*space_left_action/ {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$ROOT/etc/audit/auditd.conf" 2>/dev/null || true)"
        audit_record "Guest OS" "V-244543" "$benchmark" "$benchmark_version" \
            "RHEL 8 audit storage must alert administrators at 75 percent" "Medium" "Manual Review" \
            "Current space_left_action=${space_left_action:-not configured}." \
            "Provide alert-routing evidence that SA/ISSO notification is received at the configured threshold." "manual" "$source_url"
    else
        local audit_state audit_rule_state
        audit_state="$(service_state auditd.service)"
        if [[ "$audit_state" == "active" ]]; then
            audit_record "Guest OS" "V-258152" "$benchmark" "$benchmark_version" \
                "RHEL 9 auditd service must be active" "Medium" "Pass" \
                "auditd.service is active." "Maintain auditd service availability." "automated" "$source_url"
        elif [[ "$audit_state" == "unavailable" ]]; then
            audit_record "Guest OS" "V-258152" "$benchmark" "$benchmark_version" \
                "RHEL 9 auditd service must be active" "Medium" "Error" \
                "systemctl is unavailable." "Run the audit on the target VM with systemd available." "automated" "$source_url"
        else
            audit_record "Guest OS" "V-258152" "$benchmark" "$benchmark_version" \
                "RHEL 9 auditd service must be active" "Medium" "Fail" \
                "auditd.service state=${audit_state:-unknown}." \
                "Enable and start auditd after reviewing existing audit configuration." "automated" "$source_url"
        fi

        audit_rule_state="$(awk '/execve/ && /-C[[:space:]]+(uid!=euid|gid!=egid)/ { found=1 } END { print found ? "present" : "missing" }' "$ROOT/etc/audit/rules.d/"*.rules 2>/dev/null || printf 'missing')"
        if [[ "$audit_rule_state" == "present" ]]; then
            audit_record "Guest OS" "V-258176" "$benchmark" "$benchmark_version" \
                "RHEL 9 must audit execution of privileged execve calls" "Medium" "Pass" \
                "A configured audit rule references execve and privilege transitions." \
                "Keep the rule loaded for both relevant architectures and reload after approved changes." "automated" "$source_url"
        else
            audit_record "Guest OS" "V-258176" "$benchmark" "$benchmark_version" \
                "RHEL 9 must audit execution of privileged execve calls" "Medium" "Fail" \
                "No configured execve privilege-transition rule was found." \
                "Add the DISA-specified b32/b64 execve rules through the approved audit configuration." "automated" "$source_url"
        fi
    fi
}

record_was_explicit=0
if [[ -z "$RECORD_FILE" ]]; then
    OUTPUT_DIR="${STIG_OUTPUT_DIR:-$PWD/stig-reports}"
    mkdir -p "$OUTPUT_DIR"
    RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
    RECORD_FILE="$OUTPUT_DIR/.stig-audit-$RUN_ID.tsv"
    STIG_RECORD_FILE="$RECORD_FILE"
    record_was_explicit=0
else
    STIG_RECORD_FILE="$RECORD_FILE"
    record_was_explicit=1
fi
if (( record_was_explicit == 0 )); then
    : > "$RECORD_FILE" 2>/dev/null || { printf 'Cannot create record file: %s\n' "$RECORD_FILE" >&2; exit 3; }
else
    [[ -f "$RECORD_FILE" ]] || { printf 'Record file does not exist: %s\n' "$RECORD_FILE" >&2; exit 3; }
fi

os_version="$(os_value VERSION_ID)"
if [[ "$(os_value ID)" != "rhel" && "$(os_value ID)" != "redhat" ]]; then
    audit_record "Guest OS" "OS-IDENTITY" "DISA RHEL STIG" "N/A" \
        "RHEL operating system applicability" "High" "Not Applicable" \
        "Detected ID=$(os_value ID), expected rhel." "Run stig_oracle_azure.sh on Oracle Linux." "applicability" \
        "https://public.cyber.mil/stigs/downloads/"
else
    run_rhel_audit "$os_version"
fi

if (( record_was_explicit == 0 )); then
    audit_write_reports "$OUTPUT_DIR" "$RUN_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$(hostname)" "$(os_value ID)" "$os_version" "not checked" "read-only"
    code="$(audit_exit_code)"
    rm -f "$RECORD_FILE"
    exit "$code"
fi
