# Troubleshooting the STIG audit

The scripts are audit-only. Do not expect them to install packages, restart services, alter SSH/PAM, or change Azure resources.

## Exit code 3

Check the invocation and output location:

```bash
./audit_azure_vm.sh --help
mkdir -p "$HOME/stig-reports"
./audit_azure_vm.sh --output-dir "$HOME/stig-reports"
```

`3` means invalid arguments, an output-file problem, or a component invocation could not be prepared.

## OS detection reports `Error` or `Not Applicable`

The auditor reads `/etc/os-release` and supports these values:

- `ID=ol` or `ID=oracle`, major 8
- `ID=rhel` or `ID=redhat`, major 8 or 9

It deliberately does not use `/etc/redhat-release` to label Oracle Linux as RHEL. Verify the VM image identity and select the current official DISA benchmark for a different release.

## SSH checks return `Error`

The check uses `sshd -T`. Run with enough privilege to parse SSH host keys/configuration and confirm `sshd` exists:

```bash
command -v sshd
sudo sshd -T | grep -Ei 'permitrootlogin|permitemptypasswords'
```

Validate effective drop-in configuration. Do not fix a failed check by editing a file through this project; use the site's approved change and SSH validation procedure.

## PAM checks return `Fail`

Inspect the selected `authselect` profile and generated PAM stack for `nullok`. On OL/RHEL 8+ use site-approved `authselect` management rather than directly editing generated PAM files.

```bash
sudo authselect current
sudo grep -nE '^[[:space:]]*[^#].*[[:space:]]nullok' \
  /etc/pam.d/system-auth /etc/pam.d/password-auth
```

## Auditd or audit-rule checks return `Fail`

Review service and loaded-rule evidence separately:

```bash
systemctl is-active auditd
sudo auditctl -l
sudo grep -R -n execve /etc/audit/rules.d
stat -c '%a %U:%G %n' /var/log/audit
```

RHEL 8 audit alert-delivery evidence is **Manual Review** because a configuration value alone does not prove SA/ISSO notification.

## Oracle checks return `DB-PREREQ` or `DB-CONNECTION`

The database component executes only SELECT statements. Verify:

1. Run under the Oracle software owner.
2. `ORACLE_HOME` and `PATH` refer to the correct 19c database home.
3. OS authentication is available for `/ as sysdba`, or an approved read-only connection mechanism is configured.
4. `v$parameter`, `dba_profiles`, and audit policy views are visible to the audit principal.

```bash
sudo -u oracle -s
export ORACLE_HOME=/path/from/your/validated/oracle/inventory
export PATH="$ORACLE_HOME/bin:$PATH"
"$ORACLE_HOME/bin/sqlplus" -S "/ as sysdba" <<'SQL'
select banner_full from v$version;
exit
SQL
```

Never place a password in the report path, command line, or an environment variable passed to a shared runner.

## The report has many Manual Review results

That is expected. The script cannot infer:

- approved authorization/session/failure limits
- identity-provider and account-lifecycle integration
- enterprise audit retention and alert delivery
- PPSM CAL listener/service allow lists
- FIPS cryptographic boundary evidence
- Azure NSGs, public IPs, Bastion/JIT, managed-disk encryption, backup, Defender, or Azure Monitor

Attach evidence from the authorized system and treat the JSON result as audit input, not an attestation.

## Report files are missing or invalid

Confirm `audit_azure_vm.sh` completed all three output files. Validate JSON with:

```bash
python3 -m json.tool /path/to/stig-audit-*.json >/dev/null
```

Protect reports with restrictive permissions because they contain host and security configuration metadata:

```bash
umask 077
```

## Tests

Run from the repository root:

```bash
bash tests/run-tests.sh
```

Tests use fixtures; they do not prove compliance of the VM on which they are run. A VM assessment still requires execution of the audit on that VM plus review of the site-specific and Azure evidence.
