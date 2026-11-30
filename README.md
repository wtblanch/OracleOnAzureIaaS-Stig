# Oracle on Azure VM STIG audit

Read-only audit scripts for Oracle Database running on Red Hat Enterprise Linux (RHEL) or Oracle Linux (OL/OEL) Azure IaaS virtual machines. The main entry point detects the guest distribution, runs the applicable operating-system checks, runs Oracle Database 19c dictionary checks when SQL*Plus is available, and records a separate set of Azure control-plane manual-review requirements.

> **This repository does not certify STIG compliance.** A successful local run proves only that the implemented checks observed the reported state. Controls requiring policy, external evidence, approved exceptions, database ownership context, or Azure control-plane data remain **Manual Review**. Validate each audit against the current DISA XCCDF package and your system security plan.

## What is implemented

| Scope | Supported profile | Implementation |
|---|---|---|
| Guest OS | RHEL 8, RHEL 9, Oracle Linux 8 | Distro-specific read-only checks; unsupported releases are not silently mapped to RHEL |
| Database | Oracle Database 19c | Read-only `v$parameter`, `dba_profiles`, and audit-policy queries |
| Azure IaaS | Oracle IaaS guidance | Explicit manual-review records for NSGs/private access, disk encryption, backup, Defender, and monitoring |

Control IDs, titles, benchmark releases, severities, implementation status, and evidence expectations are listed in [`stig_hardening_stig_list.csv`](stig_hardening_stig_list.csv). The implemented subset is intentionally not the entire STIG.

## Quick start

Run as an authorized operator. `sudo` may be needed for guest configuration, audit files, or OS-authenticated `sqlplus`; audit-mode scripts never install packages or modify services.

```bash
chmod +x audit_azure_vm.sh stig_rhel_azure.sh stig_oracle_azure.sh \
  stig_oracle_database.sh tests/run-tests.sh

# Read-only audit. Detects OL 8 or RHEL 8/9.
sudo -E ./audit_azure_vm.sh --output-dir /var/log/oracle-stig-audit

# Oracle Database checks use / as sysdba by default. Run with the Oracle
# software owner's ORACLE_HOME environment; prefer OS authentication.
sudo -u oracle env ORACLE_HOME=/u01/app/oracle/product/19.0.0/dbhome_1 \
  ./audit_azure_vm.sh --skip-database   # guest-only
```

For database checks on a VM:

```bash
sudo -u oracle -s
export ORACLE_HOME=/path/from/your/validated/oracle/inventory
export PATH="$ORACLE_HOME/bin:$PATH"
./audit_azure_vm.sh --output-dir "$HOME/stig-reports"
```

Do not put passwords in `STIG_ORACLE_CONNECT`. If a site cannot use `/ as sysdba`, provide a protected wallet/OS-authenticated mechanism rather than a clear-text credential. See [SECURITY.md](SECURITY.md).

Each run produces:

- `stig-audit-<timestamp>.txt` - human-readable report
- `stig-audit-<timestamp>.json` - machine-readable report and summary
- `stig-audit-<timestamp>.html` - reviewable browser report

For operational sequencing, evidence handling, triage, and closure criteria, use the [STIG audit runbook](RUNBOOK.md).

Each result records timestamp and host in the report, OS and available Oracle details, control ID, benchmark/release, severity, `Pass`, `Fail`, `Not Applicable`, `Manual Review`, or `Error`, sanitized evidence/reason, remediation/evidence guidance, and source.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Audit completed with no `Fail` or `Error`; manual reviews may remain |
| `1` | At least one automated result failed |
| `2` | At least one check could not execute or otherwise returned `Error` |
| `3` | Invalid arguments, unsupported invocation, or report filesystem failure |

## Standalone components

The components default to read-only and can create their own reports:

```bash
./stig_rhel_azure.sh
./stig_oracle_azure.sh
./stig_oracle_database.sh
```

`compliance_dashboard.sh` is retained as a compatibility entry point and delegates to `audit_azure_vm.sh`. It no longer mutates Azure or the guest and does not convert exceptions into passing controls.

## Coverage and applicable STIG releases

The release identifiers below are the profiles currently encoded for this repository, reviewed on 2026-11-30:

| Product | Baseline used | Status |
|---|---|---|
| Oracle Linux 8 | Oracle Linux 8 STIG **V2R10** | Direct OL profile; not inferred from RHEL |
| RHEL 8 | Red Hat Enterprise Linux 8 STIG **V2R9** | Direct RHEL 8 profile |
| RHEL 9 | Red Hat Enterprise Linux 9 STIG **V2R10** | Direct RHEL 9 profile |
| Oracle Database 19c | Oracle Database 19c STIG **V1R6** | Database checks are version-specific |

DISA's public download page and [STIG/SRG Library](https://public.cyber.mil/stigs/compilations/) are authoritative. The official package XCCDF and manifest must be rechecked before an assessment because benchmark releases can change without this repository changing. The following mirrors were used only to corroborate control text when the official download page was unavailable during implementation:

- [Oracle Linux 8 STIG listing](https://www.stigviewer.com/stigs/oracle_linux_8)
- [RHEL 8 STIG listing](https://www.stigviewer.com/stigs/red_hat_enterprise_linux_8)
- [RHEL 9 STIG listing](https://www.stigviewer.com/stigs/red_hat_enterprise_linux_9)
- [Oracle Database 19c STIG listing](https://www.stigviewer.com/stigs/oracle_database_19c)

Official publication/download access was not available for manifest inspection during this update. Therefore, the repository records the corroborated release identifiers above but does **not** invent publication dates. No current DISA benchmark was confirmed for Oracle Database 23ai or retained for Oracle Database 11g in this implementation. Those versions return no assumed Oracle Database result and require an approved mapping before use.

## Azure IaaS versus STIG checks

Azure is a shared-responsibility boundary, not a STIG waiver mechanism:

- Guest scripts inspect `/etc`, effective SSH configuration, audit state/rules, and Oracle dictionary output.
- Azure controls such as managed-disk encryption, Trusted Launch/Secure Boot, public IP exposure, NSGs, Bastion/JIT, Defender for Cloud, Azure Monitor, and backup are control-plane evidence. They cannot be proved from a VM shell and are reported as **Manual Review**.
- Azure managed-disk encryption does not automatically satisfy an Oracle Database or guest-level data-at-rest requirement. Assess those separately.
- The [`stig_exceptions.json`](stig_exceptions.json) file is an evidence register only. It cannot turn a failed or missing check into `Pass`.

Current Microsoft guidance used for the Azure control-plane scope:

- [Optimize security for an Oracle workload on Azure IaaS](https://learn.microsoft.com/azure/well-architected/oracle-iaas/optimize-security)
- [Architectures for Oracle Database Enterprise Edition on Azure](https://learn.microsoft.com/azure/virtual-machines/workloads/oracle/oracle-design)
- [Azure Virtual Machines security overview](https://learn.microsoft.com/azure/security/fundamentals/virtual-machines-overview)
- [Oracle on Azure VMs security guidelines](https://learn.microsoft.com/azure/cloud-adoption-framework/scenarios/oracle-on-azure/oracle-security-overview-iaas)

These are design recommendations, not DISA STIGs or attestations.

## Test

```bash
bash tests/run-tests.sh
```

The test suite uses fixtures for RHEL and Oracle Linux, fake read-only SSH/SQL*Plus output, and JSON parsing to validate routing, report fields, summary counts, exit semantics, and the absence of package, service, Azure, or in-place configuration mutations.

## Security and operations

Do not run unreviewed compliance tooling as root. Review [SECURITY.md](SECURITY.md), then protect reports as security-sensitive because host configuration and audit state may be exposed. Troubleshooting is in [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
