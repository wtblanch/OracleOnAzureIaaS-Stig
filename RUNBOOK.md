# Oracle on Azure VM STIG Audit Runbook

## Purpose

Use this runbook to execute the repository's read-only audit on an Oracle Database VM in Azure, preserve the resulting evidence, and hand findings to the appropriate OS, DBA, and Azure owners. The scripts do not remediate, install packages, restart services, change Oracle settings, modify Azure resources, or grant waivers.

This runbook supports:

- Oracle Linux 8
- Red Hat Enterprise Linux 8 or 9
- Oracle Database 19c
- Microsoft Azure IaaS manual-review evidence collection

Other product releases are outside the explicit audit profiles and must not be represented as covered.

## Roles and responsibilities

| Role | Responsibility |
|---|---|
| Change/audit coordinator | Approves the maintenance window, tracks evidence, and owns assessment closure |
| VM OS administrator | Runs guest checks and validates SSH, PAM, auditd, and file-permission findings |
| Oracle DBA | Runs SQL*Plus checks, validates database scope, and reviews Oracle findings |
| Azure administrator | Supplies NSG, NIC/public IP, Bastion/JIT, disk encryption, backup, Defender, and Monitor evidence |
| Security assessor | Selects the current DISA benchmark, reviews applicability, exceptions, and residual risk |

Do not place one person in all roles unless the organization's separation-of-duties policy permits it.

## Safety and scope

Before execution:

- Confirm this is an audit-only change.
- Confirm the VM is a disposable test VM or that production execution is authorized.
- Use a named administrative account and `sudo`; do not use direct root SSH.
- Prefer Oracle OS authentication (`/ as sysdba`). Do not put database passwords in shell history, arguments, CI variables, or reports.
- Set `umask 077` and use an access-controlled output directory.
- Confirm the local copy matches the repository revision approved for the assessment.
- Never infer STIG compliance from exit code `0`; manual-review results may remain.

## Preflight checklist

1. Record the target VM and assessment identifiers:

   ```bash
   hostname
   cat /etc/os-release
   uname -m
   date -u
   ```

2. Confirm the guest is supported:

   - `ID=ol` or `ID=oracle` with `VERSION_ID` beginning `8`
   - `ID=rhel` or `ID=redhat` with `VERSION_ID` beginning `8` or `9`

3. Confirm required read-only commands are available:

   ```bash
   command -v bash awk grep stat sshd
   systemctl is-system-running || true
   ```

4. If Oracle checks are in scope, run preflight as the Oracle software owner:

   ```bash
   sudo -u oracle -s
   echo "$ORACLE_HOME"
   command -v sqlplus
   "$ORACLE_HOME/bin/sqlplus" -S "/ as sysdba" <<'SQL'
   select banner_full from v$version where banner_full like 'Oracle Database%';
   exit
   SQL
   ```

   Stop and correct the environment if `ORACLE_HOME`, SQL*Plus, or OS-authenticated access is unavailable. Use `--skip-database` only when the run is intentionally guest-only.

5. Prepare the output directory. It should be writable only by the assessor/operator:

   ```bash
   umask 077
   install -d -m 700 "$HOME/stig-reports"
   ```

6. Optionally verify the scripts before production execution:

   ```bash
   bash -n audit_azure_vm.sh \
     stig_rhel_azure.sh stig_oracle_azure.sh stig_oracle_database.sh \
     stig_azure_platform.sh lib/stig_audit_lib.sh
   bash tests/run-tests.sh
   ```

## Run the audit

### Full guest and Oracle Database 19c run

Run from the repository root as the Oracle software owner in an environment where guest files requiring privilege are readable. If system policy requires two identities, produce separate guest-only and DBA runs and preserve both reports; do not use a database password to combine them.

```bash
umask 077
export ORACLE_HOME=/path/from/the/validated/oracle/inventory
export PATH="$ORACLE_HOME/bin:$PATH"

./audit_azure_vm.sh --output-dir "$HOME/stig-reports"
echo "audit exit code: $?"
```

For guest files requiring elevated privilege, invoke under the approved privileged access workflow, for example:

```bash
sudo -E ./audit_azure_vm.sh --output-dir /var/log/oracle-stig-audit
```

Do not assume `sudo -E` preserves only safe variables; review the approved sudoers policy and pass only `ORACLE_HOME`/`STIG_SQLPLUS` as required.

### Guest-only run

Use this when Oracle Database access is separately assessed or unavailable:

```bash
sudo -E ./audit_azure_vm.sh \
  --skip-database \
  --output-dir /var/log/oracle-stig-audit
```

### Database-only component

Run as the Oracle software owner:

```bash
sudo -u oracle -s
export ORACLE_HOME=/path/from/the/validated/oracle/inventory
export PATH="$ORACLE_HOME/bin:$PATH"
./stig_oracle_database.sh
```

### Standalone OS components

Use only when a split evidence package is intentionally required:

```bash
sudo -E ./stig_rhel_azure.sh
sudo -E ./stig_oracle_azure.sh
```

The standalone Oracle script is for Oracle Linux; it is not an alias for RHEL.

## Expected output

The main run writes three files with the same UTC run identifier:

```text
stig-audit-<timestamp>.txt
stig-audit-<timestamp>.json
stig-audit-<timestamp>.html
```

The reports contain:

- generation time and host
- detected OS and Oracle details
- control ID, benchmark/release, title, and severity
- scope and `Pass`/`Fail`/`Not Applicable`/`Manual Review`/`Error`
- sanitized evidence or reason
- remediation/evidence guidance and source
- summary counts and resulting exit code

Record the three paths, repository revision, operator, maintenance ticket, and target VM resource ID in the assessment evidence index.

## Exit-code decision table

| Exit code | Meaning | Required action |
|---:|---|---|
| `0` | No automated `Fail` or `Error` | Continue to manual-review and evidence validation |
| `1` | At least one automated control failed | Triage each result; open approved changes for valid findings |
| `2` | At least one check could not execute | Restore access/tooling or document why evidence is unavailable; rerun |
| `3` | Invocation or report-output problem | Correct syntax/path/permissions before assessment use |

Exit code `0` is not an attestation of compliance.

## Result triage

### Pass

Confirm the evidence is current, the control is applicable, and the result came from the intended target. Preserve the report with the assessment package. Do not treat a script pass as a substitute for a current DISA XCCDF review.

### Fail

1. Reproduce the check using the evidence and command described by the control.
2. Confirm the product/version and rule applicability.
3. Assign an owner to OS, DBA, or Azure/control-plane queues.
4. Open an approved change record; do not use this repository to remediate automatically.
5. Apply the approved correction through the site's standard process.
6. Re-run the audit and attach the before/after reports.

### Error

Common causes:

- `sshd -T` cannot read host configuration
- expected PAM/audit files are unavailable
- `auditd` or `systemctl` is unavailable
- `ORACLE_HOME`/SQL*Plus is incorrect
- Oracle dictionary or audit views are not visible
- the output directory is not writable

Use [TROUBLESHOOTING.md](TROUBLESHOOTING.md). Fix access/tooling without changing the security setting merely to make the audit pass, then rerun.

### Not Applicable

For unsupported OS or Oracle versions, `Not Applicable` means the implemented profile cannot assess that product. It does not mean the target is compliant. Select and document the correct current benchmark before proceeding.

### Manual Review

Collect and map evidence by owner:

- **VM OS:** current `sshd -T`, authselect profile, auditd state/rules, audit directory permissions
- **Oracle DBA:** identity integration, user/role/grant baseline, audit policies and retention, profile assignments, listener/SQLNet configuration, FIPS scope, Oracle TDE design where applicable
- **Azure:** effective NSG rules, NIC/subnet/public IP inventory, Bastion/JIT, managed-disk and encryption-at-host settings, Defender for Cloud findings, Azure Monitor/Data Collection Rules, backup policy and restore test
- **Security assessor:** current DISA XCCDF, applicability, MAC/mission-specific tailoring, PPSM CAL, exception approval, and compensating controls

## Azure evidence collection

Run authorized control-plane collection from an Azure administration workstation or approved pipeline. Do not run it as an implied guest STIG check. At minimum preserve:

- VM/NIC/public IP inventory
- effective subnet and NIC NSGs
- UDR/Azure Firewall path, if used
- Bastion and JIT access configuration
- managed-disk encryption and encryption-at-host settings
- Trusted Launch/Secure Boot evidence where required
- Azure Backup/replication policy and most recent restore test
- Defender for Cloud findings
- Azure Monitor/Log Analytics forwarding and alert configuration

Managed-disk encryption does not automatically prove Oracle TDE or guest filesystem encryption.

## Evidence preservation

1. Verify the JSON before storing it:

   ```bash
   python3 -m json.tool /path/to/stig-audit-*.json >/dev/null
   ```

2. Record checksums from the assessment host:

   ```bash
   sha256sum /path/to/stig-audit-<timestamp>.{txt,json,html} \
     > /path/to/stig-audit-<timestamp>.sha256
   ```

3. Restrict permissions:

   ```bash
   chmod 600 /path/to/stig-audit-<timestamp>.{txt,json,html,sha256}
   ```

4. Transfer through the approved evidence channel. Reports contain host and security-configuration metadata and must not be posted to public issues.

5. Retain the report, current DISA benchmark/XCCDF, benchmark manifest/version, Azure export, Oracle/OS evidence, change tickets, and approved exceptions as one assessment package.

## Remediation handoff

The audit provides guidance but is not a remediation procedure. Each change must have:

- owner and ticket
- affected VM/database and control ID
- root cause and expected state
- pre-change backup/config export
- SSH, application, and database health checks
- maintenance/rollback window
- independent approval
- post-change audit and service validation

For SSH, validate the effective configuration before restart through the site's standard change plan. For Oracle parameters, profiles, or audit settings, follow DBA change control and verify startup/cumulative-patch implications.

## Recovery and abort conditions

Abort the assessment if:

- the target identity or Oracle environment differs from the approved scope
- the repository revision does not match the approved revision
- an operator proposes changing configuration to obtain a pass
- reports contain unintended credentials or sensitive database data
- production impact or unauthorized access is observed

The scripts should not alter the target, so recovery from the audit itself is normally limited to stopping the process and preserving logs. If a separate remediation change causes impact, use that change's pre-approved rollback—not an automated action from this repository.

## Rerun and closure criteria

Close the technical audit run only when:

1. All intended scopes produced versioned reports.
2. The repository revision and benchmark versions are recorded.
3. Every `Fail` has a verified correction or formally approved treatment.
4. Every `Error` has been resolved or documented as a limitation with rerun evidence.
5. Every `Manual Review` has attached evidence and assessor disposition.
6. Every `Not Applicable` has a documented applicability rationale.
7. Azure, guest OS, and Oracle Database findings remain in distinct evidence categories.
8. The security assessor—not the script—issues the compliance conclusion.

## References

- [DoD Cyber Exchange STIG downloads](https://public.cyber.mil/stigs/downloads/)
- [DISA STIG/SRG Library compilations](https://public.cyber.mil/stigs/compilations/)
- [Microsoft: optimize security for Oracle on Azure IaaS](https://learn.microsoft.com/azure/well-architected/oracle-iaas/optimize-security)
- [Microsoft: Azure VM security overview](https://learn.microsoft.com/azure/security/fundamentals/virtual-machines-overview)
- [Repository usage](README.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Security and compliance caveats](SECURITY.md)
