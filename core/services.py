import base64
import hashlib
import io
import socket
import ssl
from datetime import datetime, timezone as dt_timezone
from cryptography.fernet import Fernet
from django.conf import settings
from django.core.files.base import ContentFile
from django.template.loader import render_to_string
from django.utils import timezone
import msal
import requests

from .models import (
    AssessmentFinding,
    AssessmentRun,
    AuditLog,
    DomainSSLCertificate,
    GeneratedReport,
    InfrastructureAsset,
)


def _get_fernet():
    raw_key = settings.FIELD_ENCRYPTION_KEY
    if raw_key:
        return Fernet(raw_key.encode("utf-8"))
    # Deterministic dev fallback derived from SECRET_KEY
    digest = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def compute_organization_health_score(organization) -> int:
    """Calculates 0-100 resilience score based on open findings weighted by severity."""
    open_findings = AssessmentFinding.objects.filter(
        organization=organization,
        status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS],
    )
    penalties = {
        AssessmentFinding.Severity.CRITICAL: 18,
        AssessmentFinding.Severity.HIGH: 10,
        AssessmentFinding.Severity.MEDIUM: 5,
        AssessmentFinding.Severity.LOW: 2,
        AssessmentFinding.Severity.INFO: 0,
    }
    total_penalty = sum(penalties.get(f.severity, 0) for f in open_findings)
    return max(0, 100 - total_penalty)


def _upsert_finding(organization, run, rule_code, defaults, asset=None):
    """Creates or refreshes an open finding by rule_code so scans don't flood duplicates."""
    existing = AssessmentFinding.objects.filter(
        organization=organization,
        rule_code=rule_code,
        status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS],
    ).first()

    if existing:
        existing.assessment_run = run
        existing.asset = asset or existing.asset
        existing.severity = defaults["severity"]
        existing.description = defaults["description"]
        existing.evidence_data = defaults.get("evidence_data", {})
        existing.save()
        return existing

    return AssessmentFinding.objects.create(
        organization=organization,
        assessment_run=run,
        asset=asset,
        rule_code=rule_code,
        **defaults,
    )


def _resolve_rule_if_healthy(organization, rule_code):
    AssessmentFinding.objects.filter(
        organization=organization,
        rule_code=rule_code,
        status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS],
    ).update(
        status=AssessmentFinding.Status.RESOLVED,
        resolution_notes="Automatically resolved on subsequent healthy assessment.",
        resolved_at=timezone.now(),
    )


# ------------------------------------------------------------------
# 1. SSL Certificate Inspection
# ------------------------------------------------------------------
def check_ssl_certificate(cert_obj: DomainSSLCertificate):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((cert_obj.domain_name, cert_obj.port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=cert_obj.domain_name) as ssock:
                cert = ssock.getpeercert()

        expiry_str = cert.get("notAfter")
        expiry_dt = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt_timezone.utc)
        issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
        issuer_name = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA"

        days_left = (expiry_dt - timezone.now()).days
        if days_left <= 0:
            status = DomainSSLCertificate.MonitorStatus.EXPIRED
        elif days_left <= 30:
            status = DomainSSLCertificate.MonitorStatus.WARNING
        else:
            status = DomainSSLCertificate.MonitorStatus.HEALTHY

        cert_obj.issuer = issuer_name[:200]
        cert_obj.ssl_expiry_date = expiry_dt
        cert_obj.status = status
        cert_obj.last_error = ""
        cert_obj.last_checked_at = timezone.now()
        cert_obj.save()

        rule_code = f"SSL-EXP-{cert_obj.domain_name.upper()}"
        if status in (DomainSSLCertificate.MonitorStatus.EXPIRED, DomainSSLCertificate.MonitorStatus.WARNING):
            _upsert_finding(
                cert_obj.organization,
                None,
                rule_code,
                {
                    "title": f"SSL certificate {'expired' if days_left <= 0 else 'expiring soon'} for {cert_obj.domain_name}",
                    "category": AssessmentFinding.Category.SSL_DOMAIN,
                    "severity": AssessmentFinding.Severity.CRITICAL if days_left <= 7 else AssessmentFinding.Severity.HIGH,
                    "description": f"Certificate issued by {issuer_name} expires on {expiry_dt:%Y-%m-%d} ({days_left} days remaining).",
                    "potential_impact": "Browsers and API clients will display security warnings, breaking portals and customer trust.",
                    "recommended_actions": "1. Renew SSL certificate via Let's Encrypt / CA.\n2. Bind renewed cert on reverse proxy or Azure App Service.\n3. Verify intermediate chain.",
                    "powershell_command": f"Invoke-WebRequest -Uri https://{cert_obj.domain_name} -UseBasicParsing | Select-Object StatusCode",
                    "evidence_data": {"domain": cert_obj.domain_name, "days_remaining": days_left, "issuer": issuer_name},
                },
            )
        else:
            _resolve_rule_if_healthy(cert_obj.organization, rule_code)
    except Exception as exc:
        cert_obj.status = DomainSSLCertificate.MonitorStatus.EXPIRED
        cert_obj.last_error = str(exc)[:250]
        cert_obj.last_checked_at = timezone.now()
        cert_obj.save()


# ------------------------------------------------------------------
# 2. Windows Server / Active Directory PowerShell Payload Evaluator
# ------------------------------------------------------------------
def evaluate_windows_ad_payload(organization, payload: dict, triggered_by=None) -> AssessmentRun:
    """
    Processes JSON collected by the read-only PowerShell Assessment Script:
    Expected keys: hostname, os_version, ad_replication_healthy, failed_dc_partners,
    domain_admins_count, pending_windows_updates, defender_enabled, backup_recent_hours
    """
    run = AssessmentRun.objects.create(
        organization=organization,
        source=AssessmentRun.AssessmentSource.WINDOWS_AD_PS,
        triggered_by=triggered_by,
        raw_payload=payload,
    )

    hostname = payload.get("hostname", "Unknown-Server")
    asset, _ = InfrastructureAsset.objects.update_or_create(
        organization=organization,
        name=hostname,
        defaults={
            "asset_type": InfrastructureAsset.AssetType.DOMAIN_CONTROLLER
            if payload.get("is_domain_controller")
            else InfrastructureAsset.AssetType.SERVER,
            "hostname_or_identifier": payload.get("fqdn", hostname),
            "operating_system": payload.get("os_name", "Windows Server"),
            "os_version": payload.get("os_version", ""),
            "last_assessed_at": timezone.now(),
        },
    )

    # Check 1: Active Directory Replication
    if payload.get("is_domain_controller"):
        rep_healthy = payload.get("ad_replication_healthy", True)
        rule_code = f"AD-REP-{hostname.upper()}"
        if not rep_healthy:
            _upsert_finding(
                organization,
                run,
                rule_code,
                {
                    "title": f"Domain Controller replication failure on {hostname}",
                    "category": AssessmentFinding.Category.ACTIVE_DIRECTORY,
                    "severity": AssessmentFinding.Severity.CRITICAL,
                    "description": f"Replication errors detected with partner(s): {payload.get('failed_dc_partners', 'See evidence')}.",
                    "potential_impact": "Changes to Active Directory (passwords, GPOs, disabled accounts) may not replicate consistently across domain controllers.",
                    "recommended_actions": (
                        "1. Check DNS resolution between domain controllers.\n"
                        "2. Verify RPC connectivity (port 135 and dynamic RPC ports).\n"
                        "3. Review replication status via repadmin.\n"
                        "4. Inspect Directory Service event logs."
                    ),
                    "powershell_command": "repadmin /replsummary; repadmin /showrepl *; dcdiag /test:Replications",
                    "evidence_data": {"partners": payload.get("failed_dc_partners", [])},
                },
                asset=asset,
            )
        else:
            _resolve_rule_if_healthy(organization, rule_code)

    # Check 2: Excessive Domain Admins
    da_count = int(payload.get("domain_admins_count", 0) or 0)
    da_rule = "AD-PRIV-DOMAIN-ADMINS"
    if da_count > 3:
        _upsert_finding(
            organization,
            run,
            da_rule,
            {
                "title": f"Excessive Domain Admin accounts detected ({da_count})",
                "category": AssessmentFinding.Category.ACCESS_PRIVILEGE,
                "severity": AssessmentFinding.Severity.HIGH,
                "description": f"{da_count} accounts belong to Domain Admins. Best practice is 2-3 break-glass/dedicated admin accounts.",
                "potential_impact": "Increases blast radius of credential theft or ransomware lateral movement.",
                "recommended_actions": "1. Audit Domain Admins membership.\n2. Separate daily user accounts from privileged accounts.\n3. Remove service accounts from Domain Admins.",
                "powershell_command": "Get-ADGroupMember -Identity 'Domain Admins' | Select-Object Name, SamAccountName, objectClass",
                "evidence_data": {"domain_admins_count": da_count},
            },
            asset=asset,
        )
    elif da_count > 0:
        _resolve_rule_if_healthy(organization, da_rule)

    # Check 3: Windows Patching
    pending_updates = int(payload.get("pending_windows_updates", 0) or 0)
    patch_rule = f"WIN-PATCH-{hostname.upper()}"
    if pending_updates >= 5:
        _upsert_finding(
            organization,
            run,
            patch_rule,
            {
                "title": f"{pending_updates} pending Windows updates on {hostname}",
                "category": AssessmentFinding.Category.ENDPOINT_PATCHING,
                "severity": AssessmentFinding.Severity.HIGH if pending_updates >= 15 else AssessmentFinding.Severity.MEDIUM,
                "description": f"Server {hostname} is missing {pending_updates} Windows patches.",
                "potential_impact": "Leaves known OS vulnerabilities exposed to ransomware and privilege escalation.",
                "recommended_actions": "1. Verify backup snapshot.\n2. Schedule maintenance window.\n3. Install security updates and reboot.",
                "powershell_command": "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10",
                "evidence_data": {"pending_updates": pending_updates},
            },
            asset=asset,
        )
    else:
        _resolve_rule_if_healthy(organization, patch_rule)

    # Check 4: Endpoint Protection
    if payload.get("defender_enabled") is False:
        _upsert_finding(
            organization,
            run,
            f"WIN-AV-{hostname.upper()}",
            {
                "title": f"Microsoft Defender / Real-time protection disabled on {hostname}",
                "category": AssessmentFinding.Category.ENDPOINT_PATCHING,
                "severity": AssessmentFinding.Severity.CRITICAL,
                "description": "Real-time malware protection is disabled or missing.",
                "potential_impact": "Server lacks active malware detection against ransomware payloads.",
                "recommended_actions": "1. Verify EDR/Antivirus service.\n2. Re-enable real-time protection.\n3. Enforce via Group Policy.",
                "powershell_command": "Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated",
                "evidence_data": {"defender_enabled": False},
            },
            asset=asset,
        )
    else:
        _resolve_rule_if_healthy(organization, f"WIN-AV-{hostname.upper()}")

    run.status = AssessmentRun.RunStatus.COMPLETED
    run.completed_at = timezone.now()
    run.health_score = compute_organization_health_score(organization)
    run.summary_text = f"Processed Windows/AD telemetry for {hostname}."
    run.save()
    return run


# ------------------------------------------------------------------
# 3. Read-Only Microsoft 365 Graph API Assessment
# ------------------------------------------------------------------
def run_m365_graph_assessment(m365_conn, triggered_by=None) -> AssessmentRun:
    organization = m365_conn.organization
    run = AssessmentRun.objects.create(
        organization=organization,
        source=AssessmentRun.AssessmentSource.M365_GRAPH,
        triggered_by=triggered_by,
    )
    try:
        client_secret = decrypt_secret(m365_conn.encrypted_client_secret)
        authority = f"https://login.microsoftonline.com/{m365_conn.tenant_id}"
        app = msal.ConfidentialClientApplication(
            m365_conn.client_id,
            authority=authority,
            client_credential=client_secret,
        )
        token_resp = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
        if "access_token" not in token_resp:
            raise RuntimeError(token_resp.get("error_description", "Failed to acquire Graph API token."))

        headers = {"Authorization": f"Bearer {token_resp['access_token']}"}
        reg_resp = requests.get(
            "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999",
            headers=headers,
            timeout=20,
        )
        if reg_resp.status_code != 200:
            raise RuntimeError(f"Graph API returned {reg_resp.status_code}: {reg_resp.text[:200]}")

        users = reg_resp.json().get("value", [])
        total_users = len(users)
        mfa_users = [u for u in users if u.get("isMfaRegistered")]
        unprotected = [u.get("userPrincipalName") for u in users if not u.get("isMfaRegistered")]

        m365_conn.total_users = total_users
        m365_conn.mfa_enabled_users = len(mfa_users)
        m365_conn.last_sync_at = timezone.now()
        m365_conn.last_sync_status = "Healthy Sync"
        m365_conn.save()

        rule_code = "M365-MFA-COVERAGE"
        if unprotected:
            _upsert_finding(
                organization,
                run,
                rule_code,
                {
                    "title": f"{len(unprotected)} Microsoft 365 user(s) lack MFA registration",
                    "category": AssessmentFinding.Category.M365_IDENTITY,
                    "severity": AssessmentFinding.Severity.CRITICAL,
                    "description": f"{len(mfa_users)}/{total_users} users have MFA registered. Unprotected sample: {', '.join(unprotected[:10])}.",
                    "potential_impact": "Accounts without MFA are highly vulnerable to phishing and Business Email Compromise (BEC).",
                    "recommended_actions": (
                        "1. Enable Security Defaults or Conditional Access requiring MFA for all users.\n"
                        "2. Enforce phishing-resistant MFA for Global/User Admins.\n"
                        "3. Block legacy authentication protocols."
                    ),
                    "powershell_command": "Connect-MgGraph -Scopes 'UserAuthenticationMethod.Read.All'; Get-MgReportAuthenticationMethodUserRegistrationDetail | Where-Object { -not $_.IsMfaRegistered }",
                    "evidence_data": {"unprotected_count": len(unprotected), "sample_users": unprotected[:20]},
                },
            )
        else:
            _resolve_rule_if_healthy(organization, rule_code)

        run.status = AssessmentRun.RunStatus.COMPLETED
        run.completed_at = timezone.now()
        run.health_score = compute_organization_health_score(organization)
        run.summary_text = f"Synced {total_users} M365 accounts ({m365_conn.mfa_coverage_percent}% MFA coverage)."
        run.raw_payload = {"total_users": total_users, "mfa_enabled": len(mfa_users)}
        run.save()
        return run

    except Exception as exc:
        m365_conn.last_sync_status = f"Error: {str(exc)[:40]}"
        m365_conn.save(update_fields=["last_sync_status"])
        run.status = AssessmentRun.RunStatus.FAILED
        run.completed_at = timezone.now()
        run.summary_text = str(exc)
        run.save()
        return run


# ------------------------------------------------------------------
# 4. WeasyPrint Branded PDF Report Generator
# ------------------------------------------------------------------
def generate_organization_pdf_report(organization, generated_by=None) -> GeneratedReport:
    from weasyprint import HTML
    health_score = compute_organization_health_score(organization)
    findings = AssessmentFinding.objects.filter(organization=organization).order_by("status", "severity")
    assets = organization.assets.all()
    backups = organization.backup_records.all()
    controls = organization.compliance_controls.all()

    html_string = render_to_string(
        "reports/executive_assessment_pdf.html",
        {
            "organization": organization,
            "health_score": health_score,
            "findings": findings,
            "assets": assets,
            "backups": backups,
            "controls": controls,
            "generated_at": timezone.now(),
        },
    )
    pdf_bytes = HTML(string=html_string).write_pdf()
    filename = f"InfraGuard_{organization.slug}_{timezone.now():%Y%m%d_%H%M}.pdf"

    report = GeneratedReport(
        organization=organization,
        title=f"IT Resilience & Compliance Report — {timezone.now():%b %Y}",
        generated_by=generated_by,
        health_score_snapshot=health_score,
    )
    report.pdf_file.save(filename, ContentFile(pdf_bytes), save=True)
    AuditLog.objects.create(
        organization=organization,
        actor=generated_by,
        action="GENERATED_PDF_REPORT",
        detail=f"Generated report {filename} (Health Score: {health_score}%)",
    )
    return report