# Security and compliance caveats

## Read-only by design

The main audit path does not remediate. In particular, it does not:

- install or update RPMs
- change SSH, PAM, firewall, sysctl, audit, or service configuration
- restart/enable/disable services
- alter Oracle parameters, profiles, users, grants, or audit policies
- modify Azure resources
- automatically accept an exception or declare a control compliant

Remediation should be performed through an independently reviewed change process with a rollback plan. Validate SSH and database connectivity before applying STIG guidance in production.

## Shared responsibility

STIG findings inside the guest and Microsoft Azure controls are separate evidence domains. Azure managed-disk encryption, host encryption, Secure Boot, NSGs, Azure Firewall, Bastion, JIT, Defender for Cloud, Azure Backup, and Azure Monitor may satisfy Azure-tenant or platform requirements, but they are not automatic substitutes for guest or Oracle controls. Conversely, guest SSH/firewall checks do not prove Azure network exposure is restricted.

## Benchmark currency

DISA benchmarks are versioned and updated independently of this repository. The authoritative source is the current package from [DoD Cyber Exchange](https://public.cyber.mil/stigs/downloads/), including its manifest and XCCDF. Review the V-ID, rule ID, severity, applicability, check, and fix text before each formal assessment. Release identifiers recorded here must not be represented as current merely because scripts execute successfully.

No current benchmark applicability is inferred for OL 9, RHEL 10, Oracle Database 23ai, or Oracle Database 11g. Add those only after documenting the official DISA source and product support status.

## Evidence handling

Reports can reveal host names, operating-system versions, SSH settings, audit configuration, database profile values, and security architecture details. Store them in an access-controlled location, apply retention and encryption requirements, and avoid uploading unreviewed reports to public issue trackers.

The SQL component defaults to Oracle OS authentication (`/ as sysdba`). Do not configure clear-text database passwords in `STIG_ORACLE_CONNECT`, command history, shell scripts, CI variables, or reports. Use a protected Oracle wallet or approved equivalent when OS authentication is unsuitable.

Report values are line/tab sanitized and escaped for JSON/HTML. They are not a data-loss-prevention control; review report contents before distribution.

## Acceptance and exceptions

An assessment owner must:

1. Confirm system/component applicability and the current benchmark release.
2. Resolve every `Fail` and `Error` or document an approved treatment.
3. Supply evidence for every `Manual Review`.
4. Obtain approval for site-specific exceptions and compensating controls.
5. Preserve the benchmark, scan version, raw report, and evidence package together.

`stig_exceptions.json` records evidence categories only. It is not an authority-to-operate, waiver list, or automatic N/A engine.
