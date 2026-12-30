"""Customer Trust Security Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'trust-center-published', 'title': 'No public trust/security center', 'severity': 'medium', 'category': 'transparency', 'kind': 'eq', 'key': 'trust_center_published', 'values': ['false'], 'good': 'true', 'fix': 'Set trust_center_published = true and verify it in your own configuration.'}, {'id': 'security-contact-published', 'title': 'No security contact (security.txt) published', 'severity': 'high', 'category': 'transparency', 'kind': 'eq', 'key': 'security_contact_published', 'values': ['false'], 'good': 'true', 'fix': 'Set security_contact_published = true and verify it in your own configuration.'}, {'id': 'vulnerability-disclosure-policy', 'title': 'No vulnerability disclosure policy', 'severity': 'high', 'category': 'disclosure', 'kind': 'eq', 'key': 'vulnerability_disclosure_policy', 'values': ['false'], 'good': 'true', 'fix': 'Set vulnerability_disclosure_policy = true and verify it in your own configuration.'}, {'id': 'bug-bounty-or-safe-harbor', 'title': 'No safe-harbor for researchers', 'severity': 'medium', 'category': 'disclosure', 'kind': 'eq', 'key': 'bug_bounty_or_safe_harbor', 'values': ['false'], 'good': 'true', 'fix': 'Set bug_bounty_or_safe_harbor = true and verify it in your own configuration.'}, {'id': 'soc2-or-iso27001-status-clear', 'title': 'SOC 2 / ISO 27001 status is unclear', 'severity': 'high', 'category': 'compliance', 'kind': 'eq', 'key': 'soc2_or_iso27001_status_clear', 'values': ['false'], 'good': 'true', 'fix': 'Set soc2_or_iso27001_status_clear = true and verify it in your own configuration.'}, {'id': 'penetration-test-summary-shared', 'title': 'No pentest summary available under NDA', 'severity': 'medium', 'category': 'assurance', 'kind': 'eq', 'key': 'penetration_test_summary_shared', 'values': ['false'], 'good': 'true', 'fix': 'Set penetration_test_summary_shared = true and verify it in your own configuration.'}, {'id': 'subprocessors-list-published', 'title': 'Subprocessors list is not published', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'subprocessors_list_published', 'values': ['false'], 'good': 'true', 'fix': 'Set subprocessors_list_published = true and verify it in your own configuration.'}, {'id': 'dpa-available', 'title': 'No DPA available for customers', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'dpa_available', 'values': ['false'], 'good': 'true', 'fix': 'Set dpa_available = true and verify it in your own configuration.'}, {'id': 'privacy-policy-current', 'title': 'Privacy policy is outdated', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'privacy_policy_current', 'values': ['false'], 'good': 'true', 'fix': 'Set privacy_policy_current = true and verify it in your own configuration.'}, {'id': 'data-retention-published', 'title': 'Data retention periods are not published', 'severity': 'medium', 'category': 'privacy', 'kind': 'eq', 'key': 'data_retention_published', 'values': ['false'], 'good': 'true', 'fix': 'Set data_retention_published = true and verify it in your own configuration.'}, {'id': 'data-deletion-process-documented', 'title': 'Data deletion process is not documented', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'data_deletion_process_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set data_deletion_process_documented = true and verify it in your own configuration.'}, {'id': 'data-export-available', 'title': 'Customers cannot export their data', 'severity': 'medium', 'category': 'privacy', 'kind': 'eq', 'key': 'data_export_available', 'values': ['false'], 'good': 'true', 'fix': 'Set data_export_available = true and verify it in your own configuration.'}, {'id': 'sso-saml-available', 'title': 'SSO/SAML not available for enterprise', 'severity': 'medium', 'category': 'identity', 'kind': 'eq', 'key': 'sso_saml_available', 'values': ['false'], 'good': 'true', 'fix': 'Set sso_saml_available = true and verify it in your own configuration.'}, {'id': 'mfa-available-for-customers', 'title': 'MFA not available for customers', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'mfa_available_for_customers', 'values': ['false'], 'good': 'true', 'fix': 'Set mfa_available_for_customers = true and verify it in your own configuration.'}, {'id': 'audit-logs-available-to-customers', 'title': 'Customer audit logs are not available', 'severity': 'medium', 'category': 'transparency', 'kind': 'eq', 'key': 'audit_logs_available_to_customers', 'values': ['false'], 'good': 'true', 'fix': 'Set audit_logs_available_to_customers = true and verify it in your own configuration.'}, {'id': 'encryption-at-rest-documented', 'title': 'Encryption at rest is not documented', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'encryption_at_rest_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set encryption_at_rest_documented = true and verify it in your own configuration.'}, {'id': 'encryption-in-transit-documented', 'title': 'Encryption in transit is not documented', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'encryption_in_transit_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set encryption_in_transit_documented = true and verify it in your own configuration.'}, {'id': 'key-management-documented', 'title': 'Key management is not documented', 'severity': 'medium', 'category': 'crypto', 'kind': 'eq', 'key': 'key_management_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set key_management_documented = true and verify it in your own configuration.'}, {'id': 'backups-documented', 'title': 'Backup policy is not documented', 'severity': 'medium', 'category': 'resilience', 'kind': 'eq', 'key': 'backups_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set backups_documented = true and verify it in your own configuration.'}, {'id': 'uptime-sla-published', 'title': 'No uptime SLA published', 'severity': 'low', 'category': 'resilience', 'kind': 'eq', 'key': 'uptime_sla_published', 'values': ['false'], 'good': 'true', 'fix': 'Set uptime_sla_published = true and verify it in your own configuration.'}, {'id': 'status-page-public', 'title': 'No public status page', 'severity': 'medium', 'category': 'transparency', 'kind': 'eq', 'key': 'status_page_public', 'values': ['false'], 'good': 'true', 'fix': 'Set status_page_public = true and verify it in your own configuration.'}, {'id': 'incident-communication-plan', 'title': 'No incident communication plan', 'severity': 'high', 'category': 'incident', 'kind': 'eq', 'key': 'incident_communication_plan', 'values': ['false'], 'good': 'true', 'fix': 'Set incident_communication_plan = true and verify it in your own configuration.'}, {'id': 'breach-notification-commitment', 'title': 'No breach-notification commitment/timeline', 'severity': 'critical', 'category': 'incident', 'kind': 'eq', 'key': 'breach_notification_commitment', 'values': ['false'], 'good': 'true', 'fix': 'Set breach_notification_commitment = true and verify it in your own configuration.'}, {'id': 'security-questionnaire-pack-ready', 'title': 'No ready security questionnaire pack', 'severity': 'medium', 'category': 'assurance', 'kind': 'eq', 'key': 'security_questionnaire_pack_ready', 'values': ['false'], 'good': 'true', 'fix': 'Set security_questionnaire_pack_ready = true and verify it in your own configuration.'}, {'id': 'caiq-or-sig-completed', 'title': 'CAIQ/SIG questionnaire not completed', 'severity': 'low', 'category': 'assurance', 'kind': 'eq', 'key': 'caiq_or_sig_completed', 'values': ['false'], 'good': 'true', 'fix': 'Set caiq_or_sig_completed = true and verify it in your own configuration.'}, {'id': 'employee-background-checks', 'title': 'Employee background checks not done', 'severity': 'medium', 'category': 'people', 'kind': 'eq', 'key': 'employee_background_checks', 'values': ['false'], 'good': 'true', 'fix': 'Set employee_background_checks = true and verify it in your own configuration.'}, {'id': 'security-training-for-staff', 'title': 'Staff security training not done', 'severity': 'high', 'category': 'people', 'kind': 'eq', 'key': 'security_training_for_staff', 'values': ['false'], 'good': 'true', 'fix': 'Set security_training_for_staff = true and verify it in your own configuration.'}, {'id': 'access-reviews-done', 'title': 'Internal access reviews not done', 'severity': 'high', 'category': 'identity', 'kind': 'eq', 'key': 'access_reviews_done', 'values': ['false'], 'good': 'true', 'fix': 'Set access_reviews_done = true and verify it in your own configuration.'}, {'id': 'vendor-security-reviews-done', 'title': 'Vendor security reviews not done', 'severity': 'high', 'category': 'third-party', 'kind': 'eq', 'key': 'vendor_security_reviews_done', 'values': ['false'], 'good': 'true', 'fix': 'Set vendor_security_reviews_done = true and verify it in your own configuration.'}, {'id': 'secure-sdlc-documented', 'title': 'Secure SDLC is not documented', 'severity': 'medium', 'category': 'appsec', 'kind': 'eq', 'key': 'secure_sdlc_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set secure_sdlc_documented = true and verify it in your own configuration.'}, {'id': 'dependency-management-documented', 'title': 'Dependency management is not documented', 'severity': 'medium', 'category': 'appsec', 'kind': 'eq', 'key': 'dependency_management_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set dependency_management_documented = true and verify it in your own configuration.'}, {'id': 'vulnerability-sla-published', 'title': 'Vulnerability remediation SLA not published', 'severity': 'medium', 'category': 'disclosure', 'kind': 'eq', 'key': 'vulnerability_sla_published', 'values': ['false'], 'good': 'true', 'fix': 'Set vulnerability_sla_published = true and verify it in your own configuration.'}, {'id': 'patching-cadence-documented', 'title': 'Patching cadence is not documented', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'patching_cadence_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set patching_cadence_documented = true and verify it in your own configuration.'}, {'id': 'logging-and-monitoring-documented', 'title': 'Logging/monitoring is not documented', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'logging_and_monitoring_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set logging_and_monitoring_documented = true and verify it in your own configuration.'}, {'id': 'data-residency-options-clear', 'title': 'Data residency options are unclear', 'severity': 'medium', 'category': 'privacy', 'kind': 'eq', 'key': 'data_residency_options_clear', 'values': ['false'], 'good': 'true', 'fix': 'Set data_residency_options_clear = true and verify it in your own configuration.'}, {'id': 'gdpr-readiness-documented', 'title': 'GDPR readiness is not documented', 'severity': 'high', 'category': 'compliance', 'kind': 'eq', 'key': 'gdpr_readiness_documented', 'values': ['false'], 'good': 'true', 'fix': 'Set gdpr_readiness_documented = true and verify it in your own configuration.'}, {'id': 'hipaa-or-sector-compliance-clear', 'title': 'Sector compliance (HIPAA etc.) is unclear', 'severity': 'medium', 'category': 'compliance', 'kind': 'eq', 'key': 'hipaa_or_sector_compliance_clear', 'values': ['false'], 'good': 'true', 'fix': 'Set hipaa_or_sector_compliance_clear = true and verify it in your own configuration.'}, {'id': 'ai-data-use-policy-published', 'title': 'AI data-use policy is not published', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'ai_data_use_policy_published', 'values': ['false'], 'good': 'true', 'fix': 'Set ai_data_use_policy_published = true and verify it in your own configuration.'}, {'id': 'customer-data-not-used-for-training', 'title': 'Customer data may train models without consent', 'severity': 'critical', 'category': 'privacy', 'kind': 'eq', 'key': 'customer_data_not_used_for_training', 'values': ['false'], 'good': 'true', 'fix': 'Set customer_data_not_used_for_training = true and verify it in your own configuration.'}, {'id': 'penetration-testing-annual', 'title': 'Annual pentest is not done', 'severity': 'high', 'category': 'assurance', 'kind': 'eq', 'key': 'penetration_testing_annual', 'values': ['false'], 'good': 'true', 'fix': 'Set penetration_testing_annual = true and verify it in your own configuration.'}, {'id': 'red-team-or-tabletop-done', 'title': 'Tabletop / red-team exercise not done', 'severity': 'low', 'category': 'incident', 'kind': 'eq', 'key': 'red_team_or_tabletop_done', 'values': ['false'], 'good': 'true', 'fix': 'Set red_team_or_tabletop_done = true and verify it in your own configuration.'}, {'id': 'insurance-coverage-reviewed', 'title': 'Cyber insurance coverage not reviewed', 'severity': 'low', 'category': 'assurance', 'kind': 'eq', 'key': 'insurance_coverage_reviewed', 'values': ['false'], 'good': 'true', 'fix': 'Set insurance_coverage_reviewed = true and verify it in your own configuration.'}, {'id': 'trust-requests-tracked', 'title': 'Trust/security requests are not tracked', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'trust_requests_tracked', 'values': ['false'], 'good': 'true', 'fix': 'Set trust_requests_tracked = true and verify it in your own configuration.'}, {'id': 'security-changelog-published', 'title': 'No security changelog / updates', 'severity': 'low', 'category': 'transparency', 'kind': 'eq', 'key': 'security_changelog_published', 'values': ['false'], 'good': 'true', 'fix': 'Set security_changelog_published = true and verify it in your own configuration.'}, {'id': 'open-source-licenses-tracked', 'title': 'Open-source licenses are not tracked', 'severity': 'medium', 'category': 'compliance', 'kind': 'eq', 'key': 'open_source_licenses_tracked', 'values': ['false'], 'good': 'true', 'fix': 'Set open_source_licenses_tracked = true and verify it in your own configuration.'}, {'id': 'sbom-available', 'title': 'No SBOM available for customers', 'severity': 'medium', 'category': 'assurance', 'kind': 'eq', 'key': 'sbom_available', 'values': ['false'], 'good': 'true', 'fix': 'Set sbom_available = true and verify it in your own configuration.'}, {'id': 'customer-security-reviews-supported', 'title': 'Customer security reviews are not supported', 'severity': 'medium', 'category': 'assurance', 'kind': 'eq', 'key': 'customer_security_reviews_supported', 'values': ['false'], 'good': 'true', 'fix': 'Set customer_security_reviews_supported = true and verify it in your own configuration.'}, {'id': 'data-processing-locations-listed', 'title': 'Data processing locations are not listed', 'severity': 'high', 'category': 'privacy', 'kind': 'eq', 'key': 'data_processing_locations_listed', 'values': ['false'], 'good': 'true', 'fix': 'Set data_processing_locations_listed = true and verify it in your own configuration.'}, {'id': 'right-to-audit-addressed', 'title': 'Right-to-audit is not addressed in contracts', 'severity': 'low', 'category': 'compliance', 'kind': 'eq', 'key': 'right_to_audit_addressed', 'values': ['false'], 'good': 'true', 'fix': 'Set right_to_audit_addressed = true and verify it in your own configuration.'}, {'id': 'security-team-contactable', 'title': 'Security team is not contactable', 'severity': 'medium', 'category': 'transparency', 'kind': 'eq', 'key': 'security_team_contactable', 'values': ['false'], 'good': 'true', 'fix': 'Set security_team_contactable = true and verify it in your own configuration.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
