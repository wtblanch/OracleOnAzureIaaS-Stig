#!/bin/bash

# Azure VM STIG Compliance Dashboard
# Features: Real-time compliance monitoring, reporting, Zero Trust validation, and STIG exceptions

set -euo pipefail

# Configuration
DASHBOARD_VERSION="2.0.0"
LOG_DIR="/var/log/stig_openscap"
BACKUP_DIR="/opt/stig-backup"
COMPLIANCE_REPORT="/tmp/stig_compliance_report.html"
AZURE_METRICS_FILE="/tmp/azure_compliance_metrics.json"
STIG_EXCEPTIONS_FILE="stig_exceptions.json"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_exception() {
    echo -e "${PURPLE}[EXCEPTION]${NC} $1"
}

# Load STIG exceptions
load_stig_exceptions() {
    if [[ -f "$STIG_EXCEPTIONS_FILE" ]]; then
        log_info "Loading STIG exceptions from $STIG_EXCEPTIONS_FILE"
        return 0
    else
        log_warn "STIG exceptions file not found: $STIG_EXCEPTIONS_FILE"
        return 1
    fi
}

# Check if a STIG control has an exception
check_stig_exception() {
    local stig_id="$1"
    if [[ -f "$STIG_EXCEPTIONS_FILE" ]]; then
        if jq -e ".stig_exceptions.azure_vm_exceptions.\"$stig_id\"" "$STIG_EXCEPTIONS_FILE" >/dev/null 2>&1; then
            return 0  # Exception exists
        fi
    fi
    return 1  # No exception
}

# Get exception details
get_exception_details() {
    local stig_id="$1"
    if check_stig_exception "$stig_id"; then
        jq -r ".stig_exceptions.azure_vm_exceptions.\"$stig_id\"" "$STIG_EXCEPTIONS_FILE" 2>/dev/null
    fi
}

# Check STIG compliance status with exceptions
check_stig_compliance() {
    log_info "Checking STIG compliance status with exceptions..."
    
    local compliance_score=0
    local total_checks=0
    local failed_checks=()
    local exceptions_applied=()
    local exception_details=()
    
    # Check AIDE installation and configuration
    if systemctl is-active --quiet aidecheck; then
        ((compliance_score++))
        log_success "AIDE is active and configured"
    else
        failed_checks+=("AIDE not active")
    fi
    ((total_checks++))
    
    # Check auditd status
    if systemctl is-active --quiet auditd; then
        ((compliance_score++))
        log_success "Auditd is active"
    else
        failed_checks+=("Auditd not active")
    fi
    ((total_checks++))
    
    # Check firewalld status
    if systemctl is-active --quiet firewalld; then
        ((compliance_score++))
        log_success "Firewalld is active"
    else
        failed_checks+=("Firewalld not active")
    fi
    ((total_checks++))
    
    # Check SSH root login disabled
    if grep -q "^PermitRootLogin no" /etc/ssh/sshd_config; then
        ((compliance_score++))
        log_success "SSH root login disabled"
    else
        failed_checks+=("SSH root login enabled")
    fi
    ((total_checks++))
    
    # Check password authentication disabled
    if grep -q "^PasswordAuthentication no" /etc/ssh/sshd_config; then
        ((compliance_score++))
        log_success "SSH password authentication disabled"
    else
        failed_checks+=("SSH password authentication enabled")
    fi
    ((total_checks++))
    
    # Check kernel parameters
    if [[ $(sysctl -n kernel.randomize_va_space) -eq 2 ]]; then
        ((compliance_score++))
        log_success "ASLR enabled"
    else
        failed_checks+=("ASLR not properly configured")
    fi
    ((total_checks++))
    
    # Check automatic updates
    if systemctl is-active --quiet dnf-automatic.timer; then
        ((compliance_score++))
        log_success "Automatic updates enabled"
    else
        failed_checks+=("Automatic updates disabled")
    fi
    ((total_checks++))
    
    # Check for STIG exceptions
    if load_stig_exceptions; then
        log_info "Checking for applicable STIG exceptions..."
        
        # Check specific controls that may have exceptions
        local exception_controls=("V-230261" "V-230262" "V-230255" "V-230256" "V-230267" "V-230269")
        
        for control in "${exception_controls[@]}"; do
            if check_stig_exception "$control"; then
                local exception_info=$(get_exception_details "$control")
                local control_name=$(echo "$exception_info" | jq -r '.control')
                local exception_reason=$(echo "$exception_info" | jq -r '.exception')
                local justification=$(echo "$exception_info" | jq -r '.justification')
                
                exceptions_applied+=("$control: $control_name")
                exception_details+=("$control|$control_name|$exception_reason|$justification")
                log_exception "Exception applied: $control - $control_name"
                log_exception "Reason: $exception_reason"
            fi
        done
    fi
    
    # Calculate compliance percentage (including exceptions)
    local effective_total=$((total_checks + ${#exceptions_applied[@]}))
    local effective_score=$((compliance_score + ${#exceptions_applied[@]}))
    local compliance_percentage=$((effective_score * 100 / effective_total))
    
    echo "Compliance Score: $effective_score/$effective_total ($compliance_percentage%)"
    echo "  - Implemented: $compliance_score"
    echo "  - Exceptions: ${#exceptions_applied[@]}"
    echo "  - Failed: ${#failed_checks[@]}"
    
    if [[ ${#failed_checks[@]} -gt 0 ]]; then
        log_warn "Failed compliance checks:"
        for check in "${failed_checks[@]}"; do
            echo "  - $check"
        done
    fi
    
    if [[ ${#exceptions_applied[@]} -gt 0 ]]; then
        log_info "Applied STIG exceptions:"
        for exception in "${exceptions_applied[@]}"; do
            echo "  - $exception"
        done
    fi
    
    # Store exception details for reporting
    echo "${exception_details[@]}" > /tmp/stig_exceptions_applied.txt
    
    return $compliance_percentage
}

# Check Zero Trust implementation
check_zero_trust() {
    log_info "Checking Zero Trust implementation..."
    
    local zero_trust_score=0
    local total_zt_checks=0
    
    # Check audit rules for Zero Trust
    if [[ -f /etc/audit/rules.d/99-zero-trust.rules ]]; then
        ((zero_trust_score++))
        log_success "Zero Trust audit rules configured"
    else
        log_warn "Zero Trust audit rules not found"
    fi
    ((total_zt_checks++))
    
    # Check Azure AD integration
    if az vm extension list --vm-name "$(hostname)" --resource-group "${RESOURCE_GROUP:-myResourceGroup}" \
        --query "[?contains(name, 'AADLoginForLinux')].name" -o tsv 2>/dev/null | grep -q "AADLoginForLinux"; then
        ((zero_trust_score++))
        log_success "Azure AD integration enabled"
    else
        log_warn "Azure AD integration not found"
    fi
    ((total_zt_checks++))
    
    # Check Azure Monitor Agent
    if systemctl is-active --quiet azuremonitoragent; then
        ((zero_trust_score++))
        log_success "Azure Monitor Agent active"
    else
        log_warn "Azure Monitor Agent not active"
    fi
    ((total_zt_checks++))
    
    # Check backup procedures
    if [[ -d "$BACKUP_DIR" ]] && [[ -f "$BACKUP_DIR/recovery.sh" ]]; then
        ((zero_trust_score++))
        log_success "Backup and recovery procedures available"
    else
        log_warn "Backup and recovery procedures not found"
    fi
    ((total_zt_checks++))
    
    local zt_percentage=$((zero_trust_score * 100 / total_zt_checks))
    echo "Zero Trust Score: $zero_trust_score/$total_zt_checks ($zt_percentage%)"
    
    return $zt_percentage
}

# Generate compliance report with exceptions
generate_compliance_report() {
    log_info "Generating compliance report with STIG exceptions..."
    
    # Load exception details
    local exception_details=()
    if [[ -f /tmp/stig_exceptions_applied.txt ]]; then
        readarray -t exception_details < /tmp/stig_exceptions_applied.txt
    fi
    
    cat > "$COMPLIANCE_REPORT" <<EOF
<!DOCTYPE html>
<html>
<head>
    <title>Azure VM STIG Compliance Report with Exceptions</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #0078d4; color: white; padding: 20px; border-radius: 5px; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }
        .success { color: #107c10; }
        .warning { color: #ff8c00; }
        .error { color: #d13438; }
        .exception { color: #8e44ad; }
        .metric { display: inline-block; margin: 10px; padding: 10px; background-color: #f3f2f1; border-radius: 3px; }
        table { width: 100%; border-collapse: collapse; margin: 10px 0; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
        .exception-table { background-color: #f8f4ff; }
        .exception-table th { background-color: #e8d5ff; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Azure VM STIG Compliance Dashboard with Exceptions</h1>
        <p>Generated: $(date)</p>
        <p>VM: $(hostname) | Resource Group: ${RESOURCE_GROUP:-myResourceGroup}</p>
        <p>Environment: Azure Cloud Platform</p>
    </div>
    
    <div class="section">
        <h2>Compliance Summary</h2>
        <div class="metric">
            <strong>STIG Compliance:</strong> $(check_stig_compliance 2>&1 | grep "Compliance Score" | cut -d' ' -f3)
        </div>
        <div class="metric">
            <strong>Zero Trust Score:</strong> $(check_zero_trust 2>&1 | grep "Zero Trust Score" | cut -d' ' -f3)
        </div>
        <div class="metric">
            <strong>STIG Exceptions Applied:</strong> ${#exception_details[@]}
        </div>
    </div>
    
    <div class="section">
        <h2>STIG Exceptions Applied</h2>
        <p><em>These controls have been excepted due to Azure platform capabilities that provide equivalent or superior security controls.</em></p>
        <table class="exception-table">
            <tr>
                <th>STIG ID</th>
                <th>Control</th>
                <th>Exception Reason</th>
                <th>Justification</th>
            </tr>
EOF
    
    # Add exception details to report
    for detail in "${exception_details[@]}"; do
        if [[ -n "$detail" ]]; then
            IFS='|' read -r stig_id control_name exception_reason justification <<< "$detail"
            cat >> "$COMPLIANCE_REPORT" <<EOF
            <tr>
                <td>$stig_id</td>
                <td>$control_name</td>
                <td>$exception_reason</td>
                <td>$justification</td>
            </tr>
EOF
        fi
    done
    
    cat >> "$COMPLIANCE_REPORT" <<EOF
        </table>
    </div>
    
    <div class="section">
        <h2>System Information</h2>
        <table>
            <tr><th>Metric</th><th>Value</th></tr>
            <tr><td>OS Version</td><td>$(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)</td></tr>
            <tr><td>Kernel Version</td><td>$(uname -r)</td></tr>
            <tr><td>Last Boot</td><td>$(who -b | awk '{print $3, $4}')</td></tr>
            <tr><td>Uptime</td><td>$(uptime -p)</td></tr>
            <tr><td>Cloud Platform</td><td>Microsoft Azure</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>Security Services Status</h2>
        <table>
            <tr><th>Service</th><th>Status</th><th>Last Check</th></tr>
            <tr><td>AIDE</td><td>$(systemctl is-active aidecheck 2>/dev/null || echo "inactive")</td><td>$(date)</td></tr>
            <tr><td>Auditd</td><td>$(systemctl is-active auditd 2>/dev/null || echo "inactive")</td><td>$(date)</td></tr>
            <tr><td>Firewalld</td><td>$(systemctl is-active firewalld 2>/dev/null || echo "inactive")</td><td>$(date)</td></tr>
            <tr><td>Azure Monitor Agent</td><td>$(systemctl is-active azuremonitoragent 2>/dev/null || echo "inactive")</td><td>$(date)</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>Recent Audit Events</h2>
        <pre>$(ausearch -ts recent 2>/dev/null | head -20 || echo "No recent audit events")</pre>
    </div>
    
    <div class="section">
        <h2>OpenSCAP Results</h2>
        <p>Latest scan: $(ls -la "$LOG_DIR"/openscap-report.html 2>/dev/null | awk '{print $6, $7, $8}' || echo "No scan found")</p>
        <p><a href="file://$LOG_DIR/openscap-report.html">View detailed OpenSCAP report</a></p>
    </div>
    
    <div class="section">
        <h2>Exception Summary</h2>
        <p><strong>Total STIG Exceptions Applied:</strong> ${#exception_details[@]}</p>
        <p><strong>Exception Categories:</strong></p>
        <ul>
            <li>Network Security: Controls handled by Azure NSG and Load Balancer</li>
            <li>Data Protection: Controls provided by Azure Disk Encryption</li>
            <li>Device Trust: Controls managed by Azure platform</li>
            <li>Continuous Monitoring: Controls provided by Azure Monitor</li>
            <li>Access Control: Controls managed by Azure RBAC</li>
        </ul>
        <p><em>Note: These exceptions are justified by Azure platform capabilities that provide equivalent or superior security controls compared to traditional on-premises implementations.</em></p>
    </div>
</body>
</html>
EOF
    
    log_success "Compliance report with exceptions generated: $COMPLIANCE_REPORT"
}

# Send metrics to Azure Monitor with exception data
send_azure_metrics() {
    log_info "Sending compliance metrics with exceptions to Azure Monitor..."
    
    local stig_score=$(check_stig_compliance 2>&1 | grep "Compliance Score" | grep -o '[0-9]*%' | cut -d'%' -f1)
    local zt_score=$(check_zero_trust 2>&1 | grep "Zero Trust Score" | grep -o '[0-9]*%' | cut -d'%' -f1)
    local exception_count=0
    
    if [[ -f /tmp/stig_exceptions_applied.txt ]]; then
        exception_count=$(wc -l < /tmp/stig_exceptions_applied.txt)
    fi
    
    cat > "$AZURE_METRICS_FILE" <<EOF
{
    "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "vm_name": "$(hostname)",
    "resource_group": "${RESOURCE_GROUP:-myResourceGroup}",
    "environment": "azure_cloud",
    "metrics": {
        "stig_compliance_score": $stig_score,
        "zero_trust_score": $zt_score,
        "stig_exceptions_applied": $exception_count,
        "uptime_seconds": $(uptime -s | xargs -I {} date -d {} +%s),
        "last_hardening": "$(az tag list --resource "/subscriptions/$(az account show --query id -o tsv)/resourceGroups/${RESOURCE_GROUP:-myResourceGroup}/providers/Microsoft.Compute/virtualMachines/$(hostname)" --query "properties.tags.lastHardened" -o tsv 2>/dev/null || echo "unknown")"
    },
    "exceptions": {
        "total_applied": $exception_count,
        "justification": "Azure platform provides equivalent or superior security controls"
    }
}
EOF
    
    # Send to Azure Monitor if workspace is configured
    if [[ -n "${WORKSPACE_ID:-}" ]]; then
        az monitor log-analytics query --workspace "$WORKSPACE_ID" \
            --analytics-query "Heartbeat | where Computer == '$(hostname)' | extend ComplianceData='$(cat "$AZURE_METRICS_FILE")'" \
            --query "[].ComplianceData" -o tsv 2>/dev/null || log_warn "Failed to send metrics to Azure Monitor"
    fi
    
    log_success "Metrics with exception data prepared for Azure Monitor"
}

# Display real-time dashboard with exceptions
show_dashboard() {
    clear
    echo "=========================================="
    echo "    Azure VM STIG Compliance Dashboard"
    echo "=========================================="
    echo "Version: $DASHBOARD_VERSION"
    echo "VM: $(hostname)"
    echo "Environment: Azure Cloud"
    echo "Time: $(date)"
    echo "=========================================="
    echo
    
    # System status
    echo "SYSTEM STATUS:"
    echo "  OS: $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)"
    echo "  Uptime: $(uptime -p)"
    echo "  Load: $(uptime | awk -F'load average:' '{print $2}')"
    echo "  Platform: Microsoft Azure"
    echo
    
    # Security services
    echo "SECURITY SERVICES:"
    echo "  AIDE: $(systemctl is-active aidecheck 2>/dev/null || echo "inactive")"
    echo "  Auditd: $(systemctl is-active auditd 2>/dev/null || echo "inactive")"
    echo "  Firewalld: $(systemctl is-active firewalld 2>/dev/null || echo "inactive")"
    echo "  Azure Monitor: $(systemctl is-active azuremonitoragent 2>/dev/null || echo "inactive")"
    echo
    
    # Compliance scores
    echo "COMPLIANCE SCORES:"
    check_stig_compliance
    echo
    check_zero_trust
    echo
    
    # STIG exceptions summary
    if [[ -f /tmp/stig_exceptions_applied.txt ]]; then
        local exception_count=$(wc -l < /tmp/stig_exceptions_applied.txt)
        echo "STIG EXCEPTIONS:"
        echo "  Applied: $exception_count exceptions"
        echo "  Justification: Azure platform capabilities"
        echo
    fi
    
    # Recent events
    echo "RECENT SECURITY EVENTS:"
    ausearch -ts recent 2>/dev/null | head -5 | while read -r line; do
        echo "  $line"
    done || echo "  No recent events"
    echo
    
    echo "=========================================="
    echo "Commands:"
    echo "  'r' - Refresh dashboard"
    echo "  'g' - Generate compliance report"
    echo "  'm' - Send metrics to Azure"
    echo "  'e' - View STIG exceptions"
    echo "  'q' - Quit"
    echo "=========================================="
}

# View STIG exceptions details
view_exceptions() {
    clear
    echo "=========================================="
    echo "           STIG Exceptions Details"
    echo "=========================================="
    echo
    
    if [[ -f "$STIG_EXCEPTIONS_FILE" ]]; then
        echo "Azure VM STIG Exceptions Summary:"
        echo
        
        # Show exception summary
        local total_exceptions=$(jq -r '.stig_exceptions.exception_summary.total_exceptions' "$STIG_EXCEPTIONS_FILE")
        local high_severity=$(jq -r '.stig_exceptions.exception_summary.high_severity_exceptions' "$STIG_EXCEPTIONS_FILE")
        local medium_severity=$(jq -r '.stig_exceptions.exception_summary.medium_severity_exceptions' "$STIG_EXCEPTIONS_FILE")
        local low_severity=$(jq -r '.stig_exceptions.exception_summary.low_severity_exceptions' "$STIG_EXCEPTIONS_FILE")
        
        echo "Total Exceptions: $total_exceptions"
        echo "  - High Severity: $high_severity"
        echo "  - Medium Severity: $medium_severity"
        echo "  - Low Severity: $low_severity"
        echo
        
        echo "Exception Categories:"
        jq -r '.stig_exceptions.exception_summary.categories | to_entries[] | "  - \(.key): \(.value) exceptions"' "$STIG_EXCEPTIONS_FILE"
        echo
        
        echo "Sample Exceptions:"
        echo
        
        # Show first 5 exceptions as examples
        jq -r '.stig_exceptions.azure_vm_exceptions | to_entries[0:5][] | "\(.key): \(.value.control)"' "$STIG_EXCEPTIONS_FILE" | while read -r line; do
            echo "  $line"
        done
        
        echo
        echo "Press Enter to return to main dashboard..."
        read
    else
        echo "STIG exceptions file not found: $STIG_EXCEPTIONS_FILE"
        echo "Press Enter to return to main dashboard..."
        read
    fi
}

# Main menu
main_menu() {
    while true; do
        show_dashboard
        read -p "Enter command: " -n 1 -r
        echo
        
        case $REPLY in
            r|R)
                # Refresh (already done in loop)
                ;;
            g|G)
                generate_compliance_report
                echo "Report generated: $COMPLIANCE_REPORT"
                read -p "Press Enter to continue..."
                ;;
            m|M)
                send_azure_metrics
                read -p "Press Enter to continue..."
                ;;
            e|E)
                view_exceptions
                ;;
            q|Q)
                log_info "Exiting dashboard..."
                exit 0
                ;;
            *)
                log_warn "Invalid command. Press Enter to continue..."
                read
                ;;
        esac
    done
}

# Command line options
case "${1:-}" in
    --report)
        generate_compliance_report
        echo "Report generated: $COMPLIANCE_REPORT"
        ;;
    --metrics)
        send_azure_metrics
        echo "Metrics sent to Azure Monitor"
        ;;
    --check)
        echo "STIG Compliance:"
        check_stig_compliance
        echo
        echo "Zero Trust:"
        check_zero_trust
        ;;
    --exceptions)
        view_exceptions
        ;;
    --help|-h)
        echo "Usage: $0 [OPTION]"
        echo "Options:"
        echo "  --report      Generate compliance report with exceptions"
        echo "  --metrics     Send metrics to Azure Monitor"
        echo "  --check       Check compliance status"
        echo "  --exceptions  View STIG exceptions details"
        echo "  --help        Show this help"
        echo "  (no args)     Start interactive dashboard"
        ;;
    *)
        main_menu
        ;;
esac 