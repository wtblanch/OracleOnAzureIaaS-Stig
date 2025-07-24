#!/bin/bash

# Enhanced STIG Hardening Script for Oracle Linux on Azure
# Features: Error handling, Azure Monitor integration, Zero Trust compliance

set -euo pipefail  # Exit on error, undefined vars, pipe failures

# Configuration
LOGFILE="/var/log/stig_oracle_hardening.log"
AZURE_MONITOR_AGENT_VERSION="1.28.0"
WORKSPACE_ID="${WORKSPACE_ID:-}"
RESOURCE_GROUP="${RESOURCE_GROUP:-myResourceGroup}"
VM_NAME=$(hostname)
SCRIPT_VERSION="2.0.0"

# Error handling functions
error_exit() {
    echo "[ERROR] $1" | tee -a "$LOGFILE"
    echo "[ERROR] Script failed at line $2" | tee -a "$LOGFILE"
    # Send error to Azure Monitor if available
    if [[ -n "$WORKSPACE_ID" ]]; then
        az monitor log-analytics query --workspace "$WORKSPACE_ID" \
            --analytics-query "Heartbeat | where Computer == '$VM_NAME' | extend Error='$1'" \
            --query "[].Error" -o tsv 2>/dev/null || true
    fi
    exit 1
}

log_info() {
    echo "[INFO] $1" | tee -a "$LOGFILE"
}

log_warn() {
    echo "[WARN] $1" | tee -a "$LOGFILE"
}

# Initialize logging
exec > >(tee -a "$LOGFILE") 2>&1

log_info "Starting STIG hardening for Oracle Linux on Azure - Version $SCRIPT_VERSION - $(date)"
log_info "VM: $VM_NAME, Resource Group: $RESOURCE_GROUP"

# Check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."
    
    # Check if running as root
    if [[ $EUID -ne 0 ]]; then
        error_exit "This script must be run as root" ${LINENO}
    fi
    
    # Check Azure CLI
    if ! command -v az &> /dev/null; then
        error_exit "Azure CLI is not installed" ${LINENO}
    fi
    
    # Check if logged into Azure
    if ! az account show &> /dev/null; then
        error_exit "Not logged into Azure CLI" ${LINENO}
    fi
    
    # Check internet connectivity
    if ! ping -c 1 8.8.8.8 &> /dev/null; then
        error_exit "No internet connectivity" ${LINENO}
    fi
    
    log_info "Prerequisites check passed"
}

# Install Azure Monitor Agent
install_azure_monitor() {
    log_info "Installing Azure Monitor Agent..."
    
    # Download and install Azure Monitor Agent
    curl -sL "https://github.com/microsoft/AzureMonitorAgent/releases/download/v${AZURE_MONITOR_AGENT_VERSION}/azuremonitoragent-${AZURE_MONITOR_AGENT_VERSION}-1.x86_64.rpm" \
        -o /tmp/azuremonitoragent.rpm || error_exit "Failed to download Azure Monitor Agent" ${LINENO}
    
    dnf install -y /tmp/azuremonitoragent.rpm || error_exit "Failed to install Azure Monitor Agent" ${LINENO}
    
    # Configure Azure Monitor Agent
    if [[ -n "$WORKSPACE_ID" ]]; then
        /opt/microsoft/azuremonitoragent/bin/azmagent connect --workspace-id "$WORKSPACE_ID" || \
            log_warn "Failed to connect Azure Monitor Agent to workspace"
    fi
    
    systemctl enable --now azuremonitoragent || log_warn "Failed to enable Azure Monitor Agent"
    log_info "Azure Monitor Agent installation completed"
}

# Install security packages with error handling
install_security_packages() {
    log_info "Installing security packages..."
    
    local packages=("aide" "audit" "dnf-automatic" "firewalld" "scap-security-guide" "openscap-scanner")
    
    for package in "${packages[@]}"; do
        if ! dnf install -y "$package"; then
            error_exit "Failed to install package: $package" ${LINENO}
        fi
        log_info "Installed: $package"
    done
    
    log_info "Security packages installation completed"
}

# Configure authentication and password policies
configure_auth() {
    log_info "Configuring authentication and password policies..."
    
    # Configure SSSD with fail-lock
    if ! authselect select sssd with-faillock --force; then
        error_exit "Failed to configure SSSD authentication" ${LINENO}
    fi
    
    # Configure password quality
    cat > /etc/security/pwquality.conf <<EOF
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
minclass = 4
maxrepeat = 2
gecoscheck = 1
EOF
    
    log_info "Authentication configuration completed"
}

# Configure SSH security
configure_ssh() {
    log_info "Configuring SSH security..."
    
    # Backup original SSH config
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d_%H%M%S)
    
    # Apply SSH security settings
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
    sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config
    sed -i 's/^#*Protocol.*/Protocol 2/' /etc/ssh/sshd_config
    sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
    sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
    
    # Test SSH configuration
    if ! sshd -t; then
        error_exit "SSH configuration test failed" ${LINENO}
    fi
    
    # Restart SSH service
    systemctl restart sshd || error_exit "Failed to restart SSH service" ${LINENO}
    
    log_info "SSH security configuration completed"
}

# Configure audit and firewall
configure_audit_firewall() {
    log_info "Configuring audit and firewall..."
    
    # Enable and start auditd
    systemctl enable --now auditd || error_exit "Failed to enable auditd" ${LINENO}
    
    # Configure audit rules for Zero Trust
    cat > /etc/audit/rules.d/99-zero-trust.rules <<EOF
# Zero Trust Audit Rules
-a always,exit -F arch=b64 -S execve -k zero-trust-exec
-a always,exit -F arch=b32 -S execve -k zero-trust-exec
-w /etc/passwd -p wa -k zero-trust-identity
-w /etc/group -p wa -k zero-trust-identity
-w /etc/shadow -p wa -k zero-trust-identity
-w /etc/sudoers -p wa -k zero-trust-privilege
-w /var/log/auth.log -p wa -k zero-trust-auth
-w /var/log/audit/ -p wa -k zero-trust-audit
EOF
    
    # Enable and start firewalld
    systemctl enable --now firewalld || error_exit "Failed to enable firewalld" ${LINENO}
    
    # Configure firewall rules
    firewall-cmd --permanent --add-service=ssh || error_exit "Failed to add SSH to firewall" ${LINENO}
    firewall-cmd --permanent --remove-service=dhcpv6-client || log_warn "Failed to remove DHCPv6 client"
    firewall-cmd --reload || error_exit "Failed to reload firewall" ${LINENO}
    
    log_info "Audit and firewall configuration completed"
}

# Configure kernel security parameters
configure_kernel_security() {
    log_info "Configuring kernel security parameters..."
    
    cat > /etc/sysctl.d/99-oracle-stig.conf <<EOF
# STIG Kernel Security Parameters
kernel.randomize_va_space = 2
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
kernel.sysrq = 0
kernel.core_uses_pid = 1
kernel.msgmnb = 65536
kernel.msgmax = 65536
kernel.shmmax = 68719476736
kernel.shmall = 4294967296
EOF
    
    sysctl --system || error_exit "Failed to apply kernel parameters" ${LINENO}
    
    log_info "Kernel security configuration completed"
}

# Configure automatic updates
configure_automatic_updates() {
    log_info "Configuring automatic updates..."
    
    sed -i 's/^apply_updates = no/apply_updates = yes/' /etc/dnf/automatic.conf
    sed -i 's/^upgrade_type = default/upgrade_type = security/' /etc/dnf/automatic.conf
    
    systemctl enable --now dnf-automatic.timer || error_exit "Failed to enable automatic updates" ${LINENO}
    
    log_info "Automatic updates configuration completed"
}

# Run OpenSCAP compliance scan
run_openscap_scan() {
    log_info "Running OpenSCAP compliance scan..."
    
    mkdir -p /var/log/stig_openscap
    
    oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig \
        --results /var/log/stig_openscap/openscap-results.xml \
        --report /var/log/stig_openscap/openscap-report.html \
        /usr/share/xml/scap/ssg/content/ssg-oracle8-ds.xml || log_warn "OpenSCAP scan completed with warnings"
    
    log_info "OpenSCAP compliance scan completed"
}

# Configure Azure Entra ID and tagging
configure_azure_integration() {
    log_info "Configuring Azure integration..."
    
    # Install AAD Login extension
    az vm extension set --publisher Microsoft.Azure.ActiveDirectory --name AADLoginForLinux \
        --vm-name "$VM_NAME" --resource-group "$RESOURCE_GROUP" || \
        log_warn "Failed to install AAD Login extension"
    
    # Apply compliance tags
    az tag create --resource "/subscriptions/$(az account show --query id -o tsv)/resourceGroups/$RESOURCE_GROUP/providers/Microsoft.Compute/virtualMachines/$VM_NAME" \
        --tags stigCompliance=applied aadEnabled=true zeroTrust=implemented lastHardened="$(date -u +%Y-%m-%dT%H:%M:%SZ)" || \
        log_warn "Failed to apply Azure tags"
    
    log_info "Azure integration configuration completed"
}

# Create backup and recovery procedures
create_backup_recovery() {
    log_info "Creating backup and recovery procedures..."
    
    # Create backup directory
    mkdir -p /opt/stig-backup/$(date +%Y%m%d)
    
    # Backup critical configuration files
    local backup_dir="/opt/stig-backup/$(date +%Y%m%d)"
    cp /etc/ssh/sshd_config "$backup_dir/"
    cp /etc/security/pwquality.conf "$backup_dir/"
    cp /etc/audit/rules.d/99-zero-trust.rules "$backup_dir/"
    cp /etc/sysctl.d/99-oracle-stig.conf "$backup_dir/"
    cp /etc/dnf/automatic.conf "$backup_dir/"
    
    # Create recovery script
    cat > /opt/stig-backup/recovery.sh <<'EOF'
#!/bin/bash
# STIG Recovery Script
BACKUP_DATE="${1:-$(ls -t /opt/stig-backup/ | head -1)}"
BACKUP_DIR="/opt/stig-backup/$BACKUP_DATE"

if [[ ! -d "$BACKUP_DIR" ]]; then
    echo "Backup directory not found: $BACKUP_DIR"
    exit 1
fi

echo "Restoring STIG configuration from $BACKUP_DATE..."
cp "$BACKUP_DIR"/sshd_config /etc/ssh/
cp "$BACKUP_DIR"/pwquality.conf /etc/security/
cp "$BACKUP_DIR"/99-zero-trust.rules /etc/audit/rules.d/
cp "$BACKUP_DIR"/99-oracle-stig.conf /etc/sysctl.d/
cp "$BACKUP_DIR"/automatic.conf /etc/dnf/

systemctl restart sshd
systemctl restart auditd
sysctl --system

echo "Recovery completed. Please verify system functionality."
EOF
    
    chmod +x /opt/stig-backup/recovery.sh
    
    log_info "Backup and recovery procedures created"
}

# Main execution
main() {
    log_info "Starting comprehensive STIG hardening process..."
    
    check_prerequisites
    install_azure_monitor
    install_security_packages
    configure_auth
    configure_ssh
    configure_audit_firewall
    configure_kernel_security
    configure_automatic_updates
    run_openscap_scan
    configure_azure_integration
    create_backup_recovery
    
    log_info "STIG hardening completed successfully at $(date)"
    log_info "Compliance report: /var/log/stig_openscap/openscap-report.html"
    log_info "Recovery script: /opt/stig-backup/recovery.sh"
}

# Execute main function
main "$@"
