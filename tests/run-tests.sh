#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

mkdir -p "$TMP_DIR/root/etc/pam.d" "$TMP_DIR/root/var/log/audit" "$TMP_DIR/bin"
chmod 700 "$TMP_DIR/root/var/log/audit"
cat > "$TMP_DIR/root/etc/pam.d/password-auth" <<'EOF'
auth required pam_unix.so
EOF
cat > "$TMP_DIR/root/etc/pam.d/system-auth" <<'EOF'
auth required pam_unix.so
EOF

chmod +x "$REPO_DIR/tests/fixtures/bin/"*

export STIG_AUDIT_ROOT="$TMP_DIR/root"
export STIG_SYSTEMCTL="$TMP_DIR/bin/systemctl"
cat > "$STIG_SYSTEMCTL" <<'EOF'
#!/usr/bin/env bash
[[ "${1:-}" == "is-active" ]] && printf 'active\n'
EOF
chmod +x "$STIG_SYSTEMCTL"

run_audit() {
    local os_file="$1" sshd="$2" sqlplus="$3" output="$4"
    STIG_OS_RELEASE_FILE="$REPO_DIR/$os_file" \
    STIG_SSHD="$REPO_DIR/$sshd" \
    STIG_SQLPLUS="$REPO_DIR/$sqlplus" \
    bash "$REPO_DIR/audit_azure_vm.sh" --output-dir "$output"
}

run_audit "tests/fixtures/etc/os-release.rhel8" \
    "tests/fixtures/bin/sshd-pass" \
    "tests/fixtures/bin/sqlplus-pass" \
    "$TMP_DIR/reports-pass"

json_pass="$(find "$TMP_DIR/reports-pass" -name '*.json' -type f -print -quit)"
[[ -n "$json_pass" ]] || fail "JSON report was not created"
python3 - "$json_pass" <<'PY' || fail "JSON report is not valid"
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
assert report["summary"]["error"] == 0
assert report["summary"]["fail"] == 0
assert report["summary"]["manual_review"] >= 10
assert report["os"]["id"] == "rhel"
assert "19c" in report["oracle"]
assert any(r["control_id"] == "V-230296" for r in report["results"])
assert any(r["scope"] == "Azure control plane" for r in report["results"])
assert any(r["scope"] == "Oracle Database" for r in report["results"])
required = {"control_id", "benchmark", "benchmark_version", "severity", "status", "evidence", "remediation"}
assert all(required <= r.keys() for r in report["results"])
PY
grep -q 'Manual Review' "$TMP_DIR/reports-pass"/*.txt || fail "human report lacks manual-review results"
grep -q 'Oracle Azure VM STIG Audit' "$TMP_DIR/reports-pass"/*.html || fail "HTML report header is missing"

set +e
run_audit "tests/fixtures/etc/os-release.rhel8" \
    "tests/fixtures/bin/sshd-fail" \
    "tests/fixtures/bin/sqlplus-fail" \
    "$TMP_DIR/reports-fail"
exit_code=$?
set -e
[[ $exit_code -eq 1 ]] || fail "failing OS/DB audit returned $exit_code, expected 1"
json_fail="$(find "$TMP_DIR/reports-fail" -name '*.json' -type f -print -quit)"
python3 - "$json_fail" <<'PY' || fail "failure report counts/statuses are incorrect"
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
assert report["summary"]["fail"] >= 5
assert any(r["control_id"] == "V-270550" and r["status"] == "Fail" for r in report["results"])
assert any(r["control_id"] == "V-230296" and r["status"] == "Fail" for r in report["results"])
PY

set +e
STIG_OS_RELEASE_FILE="$REPO_DIR/tests/fixtures/etc/os-release.ol8" \
STIG_SSHD="$REPO_DIR/tests/fixtures/bin/sshd-pass" \
STIG_SQLPLUS="$REPO_DIR/tests/fixtures/bin/sqlplus-pass" \
bash "$REPO_DIR/audit_azure_vm.sh" --output-dir "$TMP_DIR/reports-ol"
ol_exit=$?
set -e
[[ $ol_exit -eq 0 || $ol_exit -eq 1 ]] || fail "Oracle Linux fixture audit returned unexpected exit $ol_exit"
json_ol="$(find "$TMP_DIR/reports-ol" -name '*.json' -type f -print -quit)"
python3 - "$json_ol" <<'PY' || fail "Oracle Linux routing is incorrect"
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
assert report["os"]["id"] == "ol"
assert any(r["control_id"] == "V-248613" for r in report["results"])
assert not any(r["control_id"] == "V-230296" for r in report["results"])
assert report["summary"]["error"] == 0
PY

set +e
run_audit "tests/fixtures/etc/os-release.rhel8" \
    "tests/fixtures/bin/sshd-pass" \
    "tests/fixtures/bin/sqlplus-23ai" \
    "$TMP_DIR/reports-23ai"
db23_exit=$?
set -e
[[ $db23_exit -eq 0 ]] || fail "unsupported database fixture returned $db23_exit, expected applicability-only exit 0"
json_23="$(find "$TMP_DIR/reports-23ai" -name '*.json' -type f -print -quit)"
python3 - "$json_23" <<'PY' || fail "unsupported Oracle version was misclassified"
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    report = json.load(handle)
db_version = [r for r in report["results"] if r["control_id"] == "DB-VERSION"]
assert db_version and db_version[0]["status"] == "Not Applicable"
assert not any(r["control_id"].startswith("V-270") for r in report["results"])
PY

for script in audit_azure_vm.sh stig_rhel_azure.sh stig_oracle_azure.sh stig_oracle_database.sh stig_azure_platform.sh compliance_dashboard.sh lib/stig_audit_lib.sh; do
    bash -n "$REPO_DIR/$script" || fail "bash syntax failed for $script"
done

if grep -Eiq 'dnf[[:space:]]+(-y[[:space:]]+)?install|sed[[:space:]]+-i|systemctl[[:space:]]+(restart|enable|disable)|az[[:space:]]+vm' \
    "$REPO_DIR/audit_azure_vm.sh" "$REPO_DIR/stig_rhel_azure.sh" "$REPO_DIR/stig_oracle_azure.sh" \
    "$REPO_DIR/stig_oracle_database.sh" "$REPO_DIR/stig_azure_platform.sh"; then
    fail "audit scripts contain a mutating or control-plane command"
fi

printf 'PASS: shell syntax, distro routing, read-only safety, report schema, and exit semantics\n'
