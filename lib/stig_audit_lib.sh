#!/usr/bin/env bash

STIG_AUDIT_LIB_VERSION="1.0.0"

audit_sanitize() {
    local value="${1-}"
    value="${value//$'\t'/ }"
    value="${value//$'\r'/ }"
    value="${value//$'\n'/ }"
    printf '%s' "$value"
}

audit_record() {
    local scope="$1" control_id="$2" benchmark="$3" benchmark_version="$4"
    local title="$5" severity="$6" status="$7" evidence="$8" remediation="$9"
    local check_type="${10:-automated}" source_url="${11:-}"

    if [[ -z "${STIG_RECORD_FILE:-}" ]]; then
        printf 'error: STIG_RECORD_FILE is not set\n' >&2
        return 2
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$(audit_sanitize "$scope")" \
        "$(audit_sanitize "$control_id")" \
        "$(audit_sanitize "$benchmark")" \
        "$(audit_sanitize "$benchmark_version")" \
        "$(audit_sanitize "$title")" \
        "$(audit_sanitize "$severity")" \
        "$(audit_sanitize "$status")" \
        "$(audit_sanitize "$evidence")" \
        "$(audit_sanitize "$remediation")" \
        "$(audit_sanitize "$check_type")" \
        "$(audit_sanitize "$source_url")" >> "$STIG_RECORD_FILE"
}

audit_count() {
    awk -F '\t' -v wanted="$1" '$7 == wanted { count++ } END { print count + 0 }' "$STIG_RECORD_FILE"
}

audit_exit_code() {
    if (( $(audit_count "Error") > 0 )); then
        printf '2'
    elif (( $(audit_count "Fail") > 0 )); then
        printf '1'
    else
        printf '0'
    fi
}

json_escape() {
    local value="${1-}"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\b'/\\b}"
    value="${value//$'\f'/\\f}"
    value="${value//$'\n'/\\n}"
    value="${value//$'\r'/\\r}"
    value="${value//$'\t'/\\t}"
    printf '%s' "$value"
}

html_escape() {
    local value="${1-}"
    value="${value//&/&amp;}"
    value="${value//</&lt;}"
    value="${value//>/&gt;}"
    value="${value//\"/&quot;}"
    value="${value//\'/&#39;}"
    printf '%s' "$value"
}

audit_write_reports() {
    local output_dir="$1" run_id="$2" timestamp="$3" host="$4" os_name="$5"
    local os_version="$6" oracle_details="$7" mode="$8"
    local pass fail na manual error total exit_code
    local json_file="$output_dir/stig-audit-$run_id.json"
    local text_file="$output_dir/stig-audit-$run_id.txt"
    local html_file="$output_dir/stig-audit-$run_id.html"

    pass="$(audit_count "Pass")"
    fail="$(audit_count "Fail")"
    na="$(audit_count "Not Applicable")"
    manual="$(audit_count "Manual Review")"
    error="$(audit_count "Error")"
    total="$(awk 'END { print NR }' "$STIG_RECORD_FILE")"
    exit_code="$(audit_exit_code)"

    {
        printf 'Oracle Azure VM STIG Audit\n'
        printf 'Generated: %s\nHost: %s\nOS: %s %s\nOracle: %s\nMode: %s\n' \
            "$timestamp" "$host" "$os_name" "$os_version" "$oracle_details" "$mode"
        printf 'Summary: Total=%s Pass=%s Fail=%s Not Applicable=%s Manual Review=%s Error=%s Exit Code=%s\n\n' \
            "$total" "$pass" "$fail" "$na" "$manual" "$error" "$exit_code"
        while IFS=$'\t' read -r scope control_id benchmark benchmark_version title severity status evidence remediation check_type source_url; do
            printf '[%s] %s | %s | %s %s\n' "$status" "$control_id" "$severity" "$benchmark" "$benchmark_version"
            printf '  Title: %s\n  Scope: %s\n  Check: %s\n  Evidence: %s\n  Remediation: %s\n  Source: %s\n' \
                "$title" "$scope" "$check_type" "$evidence" "$remediation" "${source_url:-not recorded}"
        done < "$STIG_RECORD_FILE"
    } > "$text_file"

    {
        printf '{\n  "schema_version": 1,\n'
        printf '  "generated_at": "%s",\n  "host": "%s",\n' "$(json_escape "$timestamp")" "$(json_escape "$host")"
        printf '  "os": {"id": "%s", "version": "%s"},\n' "$(json_escape "$os_name")" "$(json_escape "$os_version")"
        printf '  "oracle": "%s",\n  "mode": "%s",\n' "$(json_escape "$oracle_details")" "$(json_escape "$mode")"
        printf '  "summary": {"total": %s, "pass": %s, "fail": %s, "not_applicable": %s, "manual_review": %s, "error": %s, "exit_code": %s},\n' \
            "$total" "$pass" "$fail" "$na" "$manual" "$error" "$exit_code"
        printf '  "results": [\n'
        local separator=""
        while IFS=$'\t' read -r scope control_id benchmark benchmark_version title severity status evidence remediation check_type source_url; do
            printf '%s    {"scope":"%s","control_id":"%s","benchmark":"%s","benchmark_version":"%s","title":"%s","severity":"%s","status":"%s","evidence":"%s","remediation":"%s","check_type":"%s","source":"%s"}' \
                "$separator" "$(json_escape "$scope")" "$(json_escape "$control_id")" "$(json_escape "$benchmark")" \
                "$(json_escape "$benchmark_version")" "$(json_escape "$title")" "$(json_escape "$severity")" \
                "$(json_escape "$status")" "$(json_escape "$evidence")" "$(json_escape "$remediation")" \
                "$(json_escape "$check_type")" "$(json_escape "$source_url")"
            separator=$',\n'
        done < "$STIG_RECORD_FILE"
        printf '\n  ]\n}\n'
    } > "$json_file"

    {
        cat <<EOF
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Oracle Azure VM STIG Audit</title>
<style>body{font:14px Arial,sans-serif;margin:2rem;color:#222}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.45rem;text-align:left;vertical-align:top}th{background:#eee}.Pass{color:#147d17}.Fail{color:#a40000;font-weight:bold}.Manual-Review{color:#8a5500}.Error{color:#8b0000;font-weight:bold}</style></head><body>
<h1>Oracle Azure VM STIG Audit</h1>
<p>Generated $(html_escape "$timestamp") | Host $(html_escape "$host") | OS $(html_escape "$os_name $os_version") | Oracle $(html_escape "$oracle_details") | Mode $(html_escape "$mode")</p>
<p><strong>Summary:</strong> Total $total, Pass $pass, Fail $fail, Not Applicable $na, Manual Review $manual, Error $error, Exit Code $exit_code</p>
<table><thead><tr><th>Status</th><th>Control</th><th>Benchmark</th><th>Severity</th><th>Title</th><th>Evidence / reason</th><th>Remediation / evidence required</th></tr></thead><tbody>
EOF
        while IFS=$'\t' read -r scope control_id benchmark benchmark_version title severity status evidence remediation check_type source_url; do
            local css_status="${status// /-}"
            printf '<tr class="%s"><td>%s</td><td>%s<br><small>%s</small></td><td>%s %s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
                "$css_status" "$(html_escape "$status")" "$(html_escape "$control_id")" "$(html_escape "$scope")" \
                "$(html_escape "$benchmark")" "$(html_escape "$benchmark_version")" "$(html_escape "$severity")" \
                "$(html_escape "$title")" "$(html_escape "$evidence")" "$(html_escape "$remediation")"
        done < "$STIG_RECORD_FILE"
        printf '</tbody></table><p>This report is audit evidence, not an authorization or declaration of compliance.</p></body></html>\n'
    } > "$html_file"

    printf '%s\n%s\n%s\n' "$text_file" "$json_file" "$html_file"
}
