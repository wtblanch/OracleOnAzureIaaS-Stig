# Azure VM STIG Hardening - Troubleshooting Guide

## Table of Contents
1. [Prerequisites Issues](#prerequisites-issues)
2. [Package Installation Problems](#package-installation-problems)
3. [SSH Configuration Issues](#ssh-configuration-issues)
4. [Azure Integration Problems](#azure-integration-problems)
5. [OpenSCAP Scan Issues](#openscap-scan-issues)
6. [Zero Trust Implementation](#zero-trust-implementation)
7. [Backup and Recovery](#backup-and-recovery)
8. [Performance Impact](#performance-impact)
9. [Compliance Validation](#compliance-validation)
10. [Emergency Recovery](#emergency-recovery)

## Prerequisites Issues

### Issue: Script fails with "This script must be run as root"
**Symptoms:** Script exits immediately with permission error
**Solution:**
```bash
sudo ./stig_rhel_azure.sh
# or
sudo ./stig_oracle_azure.sh
```

### Issue: Azure CLI not installed
**Symptoms:** "Azure CLI is not installed" error
**Solution:**
```bash
# Install Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash
# or for RHEL/Oracle
sudo dnf install azure-cli
```

### Issue: Not logged into Azure CLI
**Symptoms:** "Not logged into Azure CLI" error
**Solution:**
```bash
az login
# For headless systems, use service principal
az login --service-principal -u <app-id> -p <password> --tenant <tenant-id>
```

### Issue: No internet connectivity
**Symptoms:** "No internet connectivity" error
**Solution:**
```bash
# Check network configuration
ip route show
ping -c 1 8.8.8.8

# If behind proxy, configure environment variables
export HTTP_PROXY=http://proxy:port
export HTTPS_PROXY=http://proxy:port
```

## Package Installation Problems

### Issue: DNF repository errors
**Symptoms:** Package installation fails with repository errors
**Solution:**
```bash
# Update repository cache
sudo dnf clean all
sudo dnf makecache

# Check repository status
sudo dnf repolist

# Enable required repositories
sudo dnf config-manager --enable rhel-8-for-x86_64-baseos-rpms
sudo dnf config-manager --enable rhel-8-for-x86_64-appstream-rpms
```

### Issue: Package conflicts
**Symptoms:** Package installation fails due to conflicts
**Solution:**
```bash
# Check for package conflicts
sudo dnf check

# Resolve conflicts
sudo dnf autoremove
sudo dnf upgrade

# Install with conflict resolution
sudo dnf install --allowerasing <package-name>
```

### Issue: Insufficient disk space
**Symptoms:** Package installation fails with disk space error
**Solution:**
```bash
# Check disk space
df -h

# Clean up package cache
sudo dnf clean all

# Remove old kernels (keep current + 1)
sudo dnf remove $(dnf list installed kernel | grep -v $(uname -r) | tail -n +2 | awk '{print $1}')
```

## SSH Configuration Issues

### Issue: SSH service fails to start
**Symptoms:** "Failed to restart SSH service" error
**Solution:**
```bash
# Check SSH configuration syntax
sudo sshd -t

# View SSH service status
sudo systemctl status sshd

# Check SSH logs
sudo journalctl -u sshd -f

# Restore from backup if needed
sudo cp /etc/ssh/sshd_config.backup.* /etc/ssh/sshd_config
sudo systemctl restart sshd
```

### Issue: Locked out of SSH after hardening
**Symptoms:** Cannot connect via SSH after running script
**Solution:**
```bash
# Access via Azure Serial Console or Azure Bastion
# Check SSH configuration
sudo cat /etc/ssh/sshd_config | grep -E "(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)"

# Temporarily enable password authentication
sudo sed -i 's/^PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config
sudo systemctl restart sshd

# Verify SSH keys are properly configured
ls -la ~/.ssh/
```

### Issue: SSH key authentication not working
**Symptoms:** SSH connection fails with key authentication
**Solution:**
```bash
# Check SSH key permissions
chmod 600 ~/.ssh/id_rsa
chmod 644 ~/.ssh/id_rsa.pub
chmod 700 ~/.ssh

# Verify authorized_keys
cat ~/.ssh/authorized_keys

# Test SSH connection with verbose output
ssh -v username@hostname
```

## Azure Integration Problems

### Issue: AAD Login extension installation fails
**Symptoms:** "Failed to install AAD Login extension" warning
**Solution:**
```bash
# Check VM extension status
az vm extension list --vm-name $(hostname) --resource-group <resource-group>

# Manually install extension
az vm extension set \
  --publisher Microsoft.Azure.ActiveDirectory \
  --name AADLoginForLinux \
  --vm-name $(hostname) \
  --resource-group <resource-group>

# Verify extension installation
az vm extension show \
  --vm-name $(hostname) \
  --resource-group <resource-group> \
  --name AADLoginForLinux
```

### Issue: Azure Monitor Agent not connecting
**Symptoms:** Azure Monitor Agent fails to connect to workspace
**Solution:**
```bash
# Check agent status
sudo systemctl status azuremonitoragent

# Verify workspace configuration
sudo cat /opt/microsoft/azuremonitoragent/bin/azmagent.conf

# Manually connect to workspace
sudo /opt/microsoft/azuremonitoragent/bin/azmagent connect --workspace-id <workspace-id>

# Check agent logs
sudo journalctl -u azuremonitoragent -f
```

### Issue: Azure tags not applied
**Symptoms:** "Failed to apply Azure tags" warning
**Solution:**
```bash
# Check current tags
az tag list --resource "/subscriptions/$(az account show --query id -o tsv)/resourceGroups/<resource-group>/providers/Microsoft.Compute/virtualMachines/$(hostname)"

# Manually apply tags
az tag create \
  --resource "/subscriptions/$(az account show --query id -o tsv)/resourceGroups/<resource-group>/providers/Microsoft.Compute/virtualMachines/$(hostname)" \
  --tags stigCompliance=applied aadEnabled=true zeroTrust=implemented lastHardened="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

## OpenSCAP Scan Issues

### Issue: OpenSCAP scan fails
**Symptoms:** "OpenSCAP scan completed with warnings" or scan fails
**Solution:**
```bash
# Check OpenSCAP installation
rpm -qa | grep openscap

# Verify SCAP content
ls -la /usr/share/xml/scap/ssg/content/

# Run scan manually with verbose output
sudo oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig \
  --verbose DEVEL \
  --results /var/log/stig_openscap/openscap-results.xml \
  --report /var/log/stig_openscap/openscap-report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel8-ds.xml

# Check scan results
sudo cat /var/log/stig_openscap/openscap-results.xml
```

### Issue: SCAP content not found
**Symptoms:** "No such file or directory" for SCAP content
**Solution:**
```bash
# Install SCAP Security Guide
sudo dnf install scap-security-guide

# Verify content installation
find /usr/share/xml/scap/ssg/content/ -name "*.xml"

# Download latest content if needed
sudo dnf update scap-security-guide
```

## Zero Trust Implementation

### Issue: Zero Trust audit rules not applied
**Symptoms:** Zero Trust audit rules file not found
**Solution:**
```bash
# Check audit rules
sudo cat /etc/audit/rules.d/99-zero-trust.rules

# Manually create rules if missing
sudo tee /etc/audit/rules.d/99-zero-trust.rules <<EOF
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

# Reload audit rules
sudo augenrules --load
sudo systemctl restart auditd
```

### Issue: Azure AD integration not working
**Symptoms:** Cannot login with Azure AD credentials
**Solution:**
```bash
# Check AAD extension status
az vm extension show \
  --vm-name $(hostname) \
  --resource-group <resource-group> \
  --name AADLoginForLinux

# Verify VM is joined to Azure AD
sudo cat /etc/opt/azure/msal-extensions/msal-extensions.json

# Check AAD login logs
sudo journalctl -u aadlogin -f

# Test AAD login
ssh -o PubkeyAuthentication=no azureuser@$(hostname)
```

## Backup and Recovery

### Issue: Backup directory not created
**Symptoms:** Backup procedures not found
**Solution:**
```bash
# Check backup directory
ls -la /opt/stig-backup/

# Manually create backup
sudo mkdir -p /opt/stig-backup/$(date +%Y%m%d)
sudo cp /etc/ssh/sshd_config /opt/stig-backup/$(date +%Y%m%d)/
sudo cp /etc/security/pwquality.conf /opt/stig-backup/$(date +%Y%m%d)/
sudo cp /etc/audit/rules.d/99-zero-trust.rules /opt/stig-backup/$(date +%Y%m%d)/
sudo cp /etc/sysctl.d/99-*-stig.conf /opt/stig-backup/$(date +%Y%m%d)/
sudo cp /etc/dnf/automatic.conf /opt/stig-backup/$(date +%Y%m%d)/
```

### Issue: Recovery script not working
**Symptoms:** Recovery script fails to restore configuration
**Solution:**
```bash
# Check recovery script permissions
ls -la /opt/stig-backup/recovery.sh

# Make executable if needed
sudo chmod +x /opt/stig-backup/recovery.sh

# Run recovery manually
sudo /opt/stig-backup/recovery.sh <backup-date>

# Verify restoration
sudo systemctl status sshd auditd firewalld
```

## Performance Impact

### Issue: System performance degradation
**Symptoms:** High CPU/memory usage after hardening
**Solution:**
```bash
# Check system resources
top
htop
iostat -x 1

# Check audit log size
du -sh /var/log/audit/

# Configure audit log rotation
sudo tee /etc/audit/auditd.conf <<EOF
max_log_file = 50
num_logs = 5
EOF

# Restart auditd
sudo systemctl restart auditd
```

### Issue: AIDE scan causing performance issues
**Symptoms:** High I/O during AIDE scans
**Solution:**
```bash
# Check AIDE scan schedule
sudo crontab -l

# Adjust AIDE scan timing
sudo crontab -e
# Add: 0 2 * * * /usr/sbin/aide --check

# Configure AIDE to run during low-usage hours
sudo systemctl edit aidecheck.timer
```

## Compliance Validation

### Issue: Compliance dashboard not working
**Symptoms:** Dashboard shows errors or missing data
**Solution:**
```bash
# Check dashboard script
chmod +x compliance_dashboard.sh

# Run compliance check
./compliance_dashboard.sh --check

# Generate report
./compliance_dashboard.sh --report

# Check dashboard logs
tail -f /var/log/stig_openscap/openscap-report.html
```

### Issue: Compliance score calculation errors
**Symptoms:** Incorrect compliance percentages
**Solution:**
```bash
# Verify individual compliance checks
systemctl is-active aidecheck auditd firewalld
grep -E "(PermitRootLogin|PasswordAuthentication)" /etc/ssh/sshd_config
sysctl kernel.randomize_va_space

# Check OpenSCAP results
sudo oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig \
  --results /tmp/test-results.xml \
  /usr/share/xml/scap/ssg/content/ssg-rhel8-ds.xml
```

## Emergency Recovery

### Issue: System becomes inaccessible
**Symptoms:** Cannot access system after hardening
**Emergency Recovery Steps:**

1. **Use Azure Serial Console:**
   ```bash
   # Access via Azure Portal > VM > Serial Console
   # Login with root credentials
   ```

2. **Restore SSH configuration:**
   ```bash
   # Restore SSH from backup
   cp /etc/ssh/sshd_config.backup.* /etc/ssh/sshd_config
   systemctl restart sshd
   ```

3. **Disable problematic services:**
   ```bash
   # Temporarily disable services if needed
   systemctl stop firewalld
   systemctl stop auditd
   ```

4. **Rollback kernel parameters:**
   ```bash
   # Remove STIG kernel parameters
   rm /etc/sysctl.d/99-*-stig.conf
   sysctl --system
   ```

5. **Use recovery script:**
   ```bash
   # Run automated recovery
   /opt/stig-backup/recovery.sh
   ```

### Issue: Complete system failure
**Symptoms:** System won't boot or is completely unresponsive
**Emergency Recovery Steps:**

1. **Use Azure Recovery Options:**
   - Azure Portal > VM > Boot diagnostics
   - Check boot logs for errors

2. **Restore from Azure Backup:**
   - Azure Portal > VM > Backup
   - Restore to previous working state

3. **Redeploy VM:**
   - Create new VM from marketplace image
   - Re-run hardening script with caution

## Additional Resources

### Log Files Location
- STIG Hardening Log: `/var/log/stig_rhel_hardening.log` or `/var/log/stig_oracle_hardening.log`
- OpenSCAP Results: `/var/log/stig_openscap/`
- Audit Logs: `/var/log/audit/`
- System Logs: `/var/log/messages`

### Useful Commands
```bash
# Check all security services
systemctl status aidecheck auditd firewalld azuremonitoragent

# View recent audit events
ausearch -ts recent

# Check kernel parameters
sysctl -a | grep -E "(randomize|rp_filter|syncookies)"

# Verify file integrity
aide --check

# Check Azure integration
az vm extension list --vm-name $(hostname) --resource-group <resource-group>
```

### Support Contacts
- **Azure Support:** Azure Portal > Help + Support
- **Microsoft Documentation:** [Azure Linux VM Security](https://docs.microsoft.com/en-us/azure/virtual-machines/linux/security-recommendations)
- **STIG Documentation:** [DoD Cyber Exchange](https://public.cyber.mil/stigs/)

---

**Note:** Always test hardening scripts in a non-production environment first. Keep backup copies of critical configuration files and have a rollback plan ready. 