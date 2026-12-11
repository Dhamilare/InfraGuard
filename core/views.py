from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.conf import settings
from django.core.mail import send_mail
from django.urls import reverse, reverse_lazy
from allauth.account.views import (
    LoginView,
    PasswordChangeView,
    PasswordResetDoneView,
    PasswordResetFromKeyDoneView,
    PasswordResetFromKeyView,
    PasswordResetView,
    SignupView,
)

from .forms import (
    AgentTokenCreateForm,
    BackupJobRecordForm,
    ComplianceControlForm,
    CustomChangePasswordForm,
    CustomLoginForm,
    CustomResetPasswordForm,
    CustomResetPasswordKeyForm,
    CustomSignupForm,
    DomainSSLCertificateForm,
    FindingUpdateForm,
    InfrastructureAssetForm,
    Microsoft365ConnectionForm,
    MspTechnicianAssignmentForm,
    OrganizationCreateForm,
    OrganizationInvitationForm,
    OrganizationUpdateForm,
    RestoreTestLogForm,
)
from .models import (
    AssessmentAgentToken,
    AssessmentFinding,
    AssessmentRun,
    AuditLog,
    BackupJobRecord,
    ComplianceControl,
    DomainSSLCertificate,
    GeneratedReport,
    InfrastructureAsset,
    Microsoft365Connection,
    MspTechnicianAssignment,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    RestoreTestLog,
)
from .permissions import (
    ADMIN_ROLES,
    WRITE_ROLES,
    get_accessible_organizations,
    get_active_organization,
    require_org_access,
)
from .services import (
    check_ssl_certificate,
    compute_organization_health_score,
    encrypt_secret,
    generate_organization_pdf_report,
    run_m365_graph_assessment,
)


### Helpers

@login_required
@require_org_access(allowed_roles=WRITE_ROLES)
def asset_delete(request, asset_id):
    if request.method == "POST":
        asset = get_object_or_404(InfrastructureAsset, pk=asset_id, organization=request.active_org)
        name = asset.name
        asset.delete()
        messages.info(request, f"Removed asset '{name}'.")
    return redirect("asset_inventory")


@login_required
@require_org_access(allowed_roles=ADMIN_ROLES)
def revoke_agent_token(request, token_id):
    if request.method == "POST":
        token = get_object_or_404(AssessmentAgentToken, pk=token_id, organization=request.active_org)
        token.is_active = False
        token.save(update_fields=["is_active"])
        messages.info(request, f"Revoked collector token '{token.name}'.")
    return redirect("assessment_integrations")


@login_required
@require_org_access(allowed_roles=ADMIN_ROLES)
def revoke_invitation(request, invite_id):
    if request.method == "POST":
        inv = get_object_or_404(OrganizationInvitation, pk=invite_id, organization=request.active_org)
        inv.status = OrganizationInvitation.Status.REVOKED
        inv.save(update_fields=["status"])
        messages.info(request, f"Revoked invitation for {inv.email}.")
    return redirect("team_management")


@login_required
@require_org_access(allowed_roles=WRITE_ROLES)
def seed_ndpa_baseline(request):
    """Seeds standard NDPA 2023 / GAID 2025 IT resilience controls for Nigerian organizations."""
    if request.method == "POST":
        baseline = [
            ("NDPA-GOV-01", "Data Protection Officer (DPO) & Governance Charter", "Designate DPO/technical owner and document data processing inventory."),
            ("NDPA-CAR-02", "Annual Compliance Audit Return (CAR) Readiness", "Maintain audit evidence for annual NDPC Compliance Audit Return filing."),
            ("NDPA-IAM-03", "MFA & Privileged Access Enforcement", "Enforce MFA on all Microsoft 365, VPN, and administrative accounts."),
            ("NDPA-ENC-04", "Encryption at Rest & TLS/SSL Hygiene", "Ensure endpoint BitLocker, database encryption, and valid HTTPS certificates."),
            ("NDPA-BCP-05", "Immutable Backups & Periodic Restore Drills", "Maintain offline/immutable backups and test restoration quarterly."),
            ("NDPA-INC-06", "72-Hour Data Breach Detection & Response Plan", "Document incident escalation workflow aligned with NDPA 72-hour notification rules."),
            ("NDPA-VND-07", "Third-Party Processor & DPA Register", "Record cloud/MSP vendors processing personal data with signed DPAs."),
            ("NDPA-PAT-08", "OS & Endpoint Vulnerability Patching", "Patch critical Windows Server, AD, and endpoint vulnerabilities within 14 days."),
        ]
        created_count = 0
        for code, title, summary in baseline:
            _, created = ComplianceControl.objects.get_or_create(
                organization=request.active_org,
                framework=ComplianceControl.Framework.NDPA,
                control_code=code,
                defaults={"title": title, "requirement_summary": summary},
            )
            if created:
                created_count += 1
        messages.success(request, f"Loaded {created_count} NDPA / GAID baseline control(s).")
    return redirect("compliance_register")


@login_required
@require_org_access(allowed_roles=WRITE_ROLES)
def update_compliance_status(request, control_id):
    if request.method == "POST":
        ctrl = get_object_or_404(ComplianceControl, pk=control_id, organization=request.active_org)
        new_status = request.POST.get("status")
        if new_status in dict(ComplianceControl.ControlStatus.choices):
            ctrl.status = new_status
            ctrl.save(update_fields=["status", "updated_at"])
            messages.success(request, f"{ctrl.control_code} updated to {ctrl.get_status_display()}.")
    return redirect("compliance_register")



# ------------------------------------------------------------------
# Custom Auth & Password Reset Views (No Django defaults)
# ------------------------------------------------------------------
class CustomLoginView(LoginView):
    form_class = CustomLoginForm
    template_name = "account/login.html"


class CustomSignupView(SignupView):
    form_class = CustomSignupForm
    template_name = "account/signup.html"


class CustomPasswordResetView(PasswordResetView):
    form_class = CustomResetPasswordForm
    template_name = "account/password_reset.html"
    success_url = reverse_lazy("account_reset_password_done")


class CustomPasswordResetDoneView(PasswordResetDoneView):
    template_name = "account/password_reset_done.html"


class CustomPasswordResetFromKeyView(PasswordResetFromKeyView):
    form_class = CustomResetPasswordKeyForm
    template_name = "account/password_reset_from_key.html"
    success_url = reverse_lazy("account_reset_password_from_key_done")


class CustomPasswordResetFromKeyDoneView(PasswordResetFromKeyDoneView):
    template_name = "account/password_reset_from_key_done.html"


class CustomPasswordChangeView(PasswordChangeView):
    form_class = CustomChangePasswordForm
    template_name = "account/password_change.html"
    success_url = reverse_lazy("dashboard")


# ------------------------------------------------------------------
# Landing & Organization Onboarding / Switcher / Branding
# ------------------------------------------------------------------
def landing_page(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    return render(request, "landing.html")


@login_required
def organization_onboarding(request):
    """Create initial organization (or MSP customer org) when user has none or wants to add one."""
    accessible = get_accessible_organizations(request.user)
    active_org = get_active_organization(request)
    is_msp_admin = (
        active_org
        and active_org.org_type == Organization.OrgType.MSP
        and OrganizationMembership.objects.filter(
            user=request.user, organization=active_org, role=OrganizationMembership.Role.MSP_ADMIN, is_active=True
        ).exists()
    )

    if request.method == "POST":
        form = OrganizationCreateForm(
            request.POST,
            request.FILES,
            allow_msp_customer=bool(is_msp_admin and request.POST.get("as_msp_customer") == "1"),
            parent_msp=active_org if is_msp_admin else None,
        )
        if form.is_valid():
            org = form.save(commit=False)
            if is_msp_admin and request.POST.get("as_msp_customer") == "1":
                org.org_type = Organization.OrgType.STANDARD
                org.parent_msp = active_org
            org.save()

            if not org.parent_msp:
                role = (
                    OrganizationMembership.Role.MSP_ADMIN
                    if org.org_type == Organization.OrgType.MSP
                    else OrganizationMembership.Role.ORG_ADMIN
                )
                OrganizationMembership.objects.create(user=request.user, organization=org, role=role)

            request.user.active_organization = org
            request.user.save(update_fields=["active_organization"])
            messages.success(request, f"Organization '{org.name}' created successfully.")
            return redirect("dashboard")
    else:
        form = OrganizationCreateForm()

    return render(
        request,
        "organizations/onboarding.html",
        {"form": form, "accessible_orgs": accessible, "is_msp_admin": is_msp_admin},
    )


@login_required
def switch_organization(request, org_id):
    accessible = get_accessible_organizations(request.user)
    org = get_object_or_404(accessible, pk=org_id)
    request.user.active_organization = org
    request.user.save(update_fields=["active_organization"])
    messages.info(request, f"Switched workspace to {org.name}.")
    return redirect("dashboard")


@login_required
@require_org_access(allowed_roles=ADMIN_ROLES)
def organization_settings(request):
    """Allows updating branding (logo, light theme, Google font, colors) & contacts; blocks renaming."""
    org = request.active_org
    if request.method == "POST":
        form = OrganizationUpdateForm(request.POST, request.FILES, instance=org)
        if form.is_valid():
            form.save()
            AuditLog.objects.create(
                organization=org,
                actor=request.user,
                action="UPDATED_ORGANIZATION_BRANDING",
                detail="Updated organization branding / technical contact settings.",
            )
            messages.success(request, "Organization settings & branding updated.")
            return redirect("organization_settings")
    else:
        form = OrganizationUpdateForm(instance=org)

    return render(
        request,
        "organizations/settings.html",
        {"form": form, "organization": org, "accessible_orgs": get_accessible_organizations(request.user)},
    )



@login_required
@require_org_access(allowed_roles=ADMIN_ROLES)
def team_and_invitations(request):
    org = request.active_org
    memberships = OrganizationMembership.objects.filter(organization=org, is_active=True).select_related("user")
    invitations = OrganizationInvitation.objects.filter(organization=org).order_by("-created_at")
    tech_assignments = MspTechnicianAssignment.objects.filter(msp_organization=org).select_related(
        "technician", "customer_organization"
    )

    invite_form = OrganizationInvitationForm(prefix="invite")
    assign_form = (
        MspTechnicianAssignmentForm(msp_org=org, prefix="assign")
        if org.org_type == Organization.OrgType.MSP
        else None
    )

    if request.method == "POST":
        if "send_invite" in request.POST:
            invite_form = OrganizationInvitationForm(request.POST, prefix="invite")
            if invite_form.is_valid():
                inv = invite_form.save(commit=False)
                inv.organization = org
                inv.invited_by = request.user
                inv.save()

                accept_url = request.build_absolute_uri(reverse("accept_invitation", args=[inv.token]))
                send_mail(
                    subject=f"You are invited to join {org.name} on InfraGuard",
                    message=(
                        f"Hello,\n\n"
                        f"{request.user.full_name} has invited you to join {org.name} on InfraGuard "
                        f"with the role '{inv.get_role_display()}'.\n\n"
                        f"Accept your invitation here:\n{accept_url}\n\n"
                        f"This link expires in 7 days."
                    ),
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    recipient_list=[inv.email],
                    fail_silently=False,
                )
                messages.success(request, f"Invitation sent to {inv.email}.")
                return redirect("team_management")

        elif "assign_tech" in request.POST and org.org_type == Organization.OrgType.MSP:
            assign_form = MspTechnicianAssignmentForm(request.POST, msp_org=org, prefix="assign")
            if assign_form.is_valid():
                assign = assign_form.save(commit=False)
                assign.msp_organization = org
                assign.assigned_by = request.user
                assign.save()
                messages.success(request, "Technician assigned to customer organization.")
                return redirect("team_management")

    return render(
        request,
        "organizations/team.html",
        {
            "organization": org,
            "memberships": memberships,
            "invitations": invitations,
            "tech_assignments": tech_assignments,
            "invite_form": invite_form,
            "assign_form": assign_form,
        },
    )
   
     

@login_required
def accept_invitation(request, token):
    inv = get_object_or_404(OrganizationInvitation, token=token)
    if not inv.is_valid:
        messages.error(request, "This invitation has expired or is no longer valid.")
        return redirect("dashboard")

    OrganizationMembership.objects.update_or_create(
        user=request.user,
        organization=inv.organization,
        defaults={"role": inv.role, "is_active": True},
    )
    inv.status = OrganizationInvitation.Status.ACCEPTED
    inv.save(update_fields=["status"])
    request.user.active_organization = inv.organization
    request.user.save(update_fields=["active_organization"])
    messages.success(request, f"You have joined {inv.organization.name}.")
    return redirect("dashboard")


# ------------------------------------------------------------------
# Module 1: Executive Dashboard
# ------------------------------------------------------------------
@login_required
def executive_dashboard(request):
    org = get_active_organization(request)
    if not org:
        return redirect("organization_onboarding")

    accessible_orgs = get_accessible_organizations(request.user)
    health_score = compute_organization_health_score(org)

    findings = AssessmentFinding.objects.filter(organization=org)
    open_findings = findings.filter(status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS])
    severity_counts = dict(open_findings.values("severity").annotate(total=Count("id")).values_list("severity", "total"))

    controls = ComplianceControl.objects.filter(organization=org)
    total_controls = controls.count()
    compliant_controls = controls.filter(status=ComplianceControl.ControlStatus.COMPLIANT).count()
    compliance_percent = round((compliant_controls / total_controls) * 100, 1) if total_controls else 0

    context = {
        "organization": org,
        "accessible_orgs": accessible_orgs,
        "health_score": health_score,
        "asset_count": InfrastructureAsset.objects.filter(organization=org).count(),
        "open_findings_count": open_findings.count(),
        "critical_count": severity_counts.get(AssessmentFinding.Severity.CRITICAL, 0),
        "high_count": severity_counts.get(AssessmentFinding.Severity.HIGH, 0),
        "medium_count": severity_counts.get(AssessmentFinding.Severity.MEDIUM, 0),
        "low_count": severity_counts.get(AssessmentFinding.Severity.LOW, 0),
        "compliance_percent": compliance_percent,
        "recent_findings": open_findings[:6],
        "recent_runs": AssessmentRun.objects.filter(organization=org)[:5],
        "expiring_certs": DomainSSLCertificate.objects.filter(organization=org).exclude(
            status=DomainSSLCertificate.MonitorStatus.HEALTHY
        )[:5],
        "backup_issues": BackupJobRecord.objects.filter(organization=org).exclude(
            status=BackupJobRecord.BackupStatus.HEALTHY
        )[:5],
    }
    return render(request, "dashboard/executive.html", context)


@login_required
@require_org_access()
def dashboard_charts_data(request):
    """JSON endpoint powering Chart.js visualizations on Executive Dashboard."""
    org = request.active_org
    open_findings = AssessmentFinding.objects.filter(
        organization=org,
        status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS],
    )
    sev_data = {s: 0 for s, _ in AssessmentFinding.Severity.choices}
    for row in open_findings.values("severity").annotate(count=Count("id")):
        sev_data[row["severity"]] = row["count"]

    recent_runs = list(
        AssessmentRun.objects.filter(organization=org, status=AssessmentRun.RunStatus.COMPLETED)
        .order_by("started_at")[:10]
    )
    return JsonResponse(
        {
            "severity_breakdown": sev_data,
            "score_trend": [
                {"date": r.started_at.strftime("%d %b"), "score": r.health_score} for r in recent_runs
            ],
        }
    )


# ------------------------------------------------------------------
# Module 2: Infrastructure & SSL/Domain Management
# ------------------------------------------------------------------
@login_required
@require_org_access()
def asset_inventory(request):
    org = request.active_org
    assets = InfrastructureAsset.objects.filter(organization=org)
    certs = DomainSSLCertificate.objects.filter(organization=org)

    asset_form = InfrastructureAssetForm(prefix="asset")
    cert_form = DomainSSLCertificateForm(prefix="cert")

    if request.method == "POST":
        if request.active_org_role not in WRITE_ROLES:
            messages.error(request, "Read-only viewers cannot modify infrastructure assets.")
            return redirect("asset_inventory")

        if "create_asset" in request.POST:
            asset_form = InfrastructureAssetForm(request.POST, prefix="asset")
            if asset_form.is_valid():
                asset = asset_form.save(commit=False)
                asset.organization = org
                asset.save()
                messages.success(request, f"Asset '{asset.name}' added.")
                return redirect("asset_inventory")
        elif "create_cert" in request.POST:
            cert_form = DomainSSLCertificateForm(request.POST, prefix="cert")
            if cert_form.is_valid():
                cert = cert_form.save(commit=False)
                cert.organization = org
                cert.save()
                check_ssl_certificate(cert)
                messages.success(request, f"SSL/Domain monitor added for {cert.domain_name}.")
                return redirect("asset_inventory")

    return render(
        request,
        "infrastructure/assets.html",
        {
            "organization": org,
            "assets": assets,
            "certs": certs,
            "asset_form": asset_form,
            "cert_form": cert_form,
        },
    )


@login_required
@require_org_access(allowed_roles=WRITE_ROLES)
def run_ssl_check_view(request, cert_id):
    cert = get_object_or_404(DomainSSLCertificate, pk=cert_id, organization=request.active_org)
    check_ssl_certificate(cert)
    messages.info(request, f"Checked SSL status for {cert.domain_name}: {cert.get_status_display()}.")
    return redirect("asset_inventory")


# ------------------------------------------------------------------
# Module 3 & 4: Microsoft 365, Azure & PowerShell Agent Integrations
# ------------------------------------------------------------------
@login_required
@require_org_access()
def assessment_integrations(request):
    org = request.active_org
    m365_conn = Microsoft365Connection.objects.filter(organization=org).first()
    tokens = AssessmentAgentToken.objects.filter(organization=org).order_by("-created_at")
    new_raw_token = None

    m365_form = Microsoft365ConnectionForm(instance=m365_conn, prefix="m365")
    token_form = AgentTokenCreateForm(prefix="token")

    if request.method == "POST":
        if request.active_org_role not in ADMIN_ROLES:
            messages.error(request, "Only Admins can manage API connections or agent tokens.")
            return redirect("assessment_integrations")

        if "save_m365" in request.POST:
            m365_form = Microsoft365ConnectionForm(request.POST, instance=m365_conn, prefix="m365")
            if m365_form.is_valid():
                conn = m365_form.save(commit=False)
                conn.organization = org
                raw_secret = m365_form.cleaned_data.get("client_secret")
                if raw_secret:
                    conn.encrypted_client_secret = encrypt_secret(raw_secret)
                conn.save()
                messages.success(request, "Read-only Microsoft 365 configuration saved.")
                return redirect("assessment_integrations")

        elif "create_token" in request.POST:
            token_form = AgentTokenCreateForm(request.POST, prefix="token")
            if token_form.is_valid():
                _, new_raw_token = AssessmentAgentToken.generate_token(
                    organization=org,
                    name=token_form.cleaned_data["name"],
                    created_by=request.user,
                )
                messages.success(request, "Agent token generated. Copy it now—it will not be shown again.")

    return render(
        request,
        "assessments/integrations.html",
        {
            "organization": org,
            "m365_conn": m365_conn,
            "m365_form": m365_form,
            "tokens": tokens,
            "token_form": token_form,
            "new_raw_token": new_raw_token,
        },
    )


@login_required
@require_org_access(allowed_roles=WRITE_ROLES)
def run_m365_assessment_now(request):
    org = request.active_org
    conn = get_object_or_404(Microsoft365Connection, organization=org, is_active=True)
    run = run_m365_graph_assessment(conn, triggered_by=request.user)
    if run.status == AssessmentRun.RunStatus.COMPLETED:
        messages.success(request, run.summary_text)
    else:
        messages.error(request, f"M365 assessment failed: {run.summary_text}")
    return redirect("assessment_integrations")


# ------------------------------------------------------------------
# Module 7: Findings & Remediation Workflow
# ------------------------------------------------------------------
@login_required
@require_org_access()
def findings_register(request):
    org = request.active_org
    findings = AssessmentFinding.objects.filter(organization=org).select_related("asset", "assigned_to")
    severity = request.GET.get("severity")
    status_filter = request.GET.get("status")
    if severity:
        findings = findings.filter(severity=severity)
    if status_filter:
        findings = findings.filter(status=status_filter)

    template = "findings/_findings_table.html" if request.htmx else "findings/list.html"
    return render(request, template, {"organization": org, "findings": findings})


@login_required
@require_org_access()
def finding_detail(request, finding_id):
    org = request.active_org
    finding = get_object_or_404(AssessmentFinding, pk=finding_id, organization=org)

    if request.method == "POST":
        if request.active_org_role not in WRITE_ROLES:
            messages.error(request, "Read-only users cannot update findings.")
            return redirect("finding_detail", finding_id=finding.id)
        form = FindingUpdateForm(request.POST, instance=finding, organization=org)
        if form.is_valid():
            obj = form.save(commit=False)
            if obj.status == AssessmentFinding.Status.RESOLVED and not obj.resolved_at:
                obj.resolved_at = timezone.now()
            obj.save()
            messages.success(request, "Finding updated.")
            return redirect("finding_detail", finding_id=finding.id)
    else:
        form = FindingUpdateForm(instance=finding, organization=org)

    return render(request, "findings/detail.html", {"organization": org, "finding": finding, "form": form})


# ------------------------------------------------------------------
# Module 5: Backup & Disaster Recovery
# ------------------------------------------------------------------
@login_required
@require_org_access()
def backup_and_dr(request):
    org = request.active_org
    backups = BackupJobRecord.objects.filter(organization=org).select_related("asset")
    restore_tests = RestoreTestLog.objects.filter(organization=org).select_related("backup_job", "tested_by")

    backup_form = BackupJobRecordForm(organization=org, prefix="backup")
    restore_form = RestoreTestLogForm(organization=org, prefix="restore")

    if request.method == "POST" and request.active_org_role in WRITE_ROLES:
        if "add_backup" in request.POST:
            backup_form = BackupJobRecordForm(request.POST, organization=org, prefix="backup")
            if backup_form.is_valid():
                rec = backup_form.save(commit=False)
                rec.organization = org
                rec.save()
                messages.success(request, "Backup job registered.")
                return redirect("backup_and_dr")
        elif "add_restore" in request.POST:
            restore_form = RestoreTestLogForm(request.POST, request.FILES, organization=org, prefix="restore")
            if restore_form.is_valid():
                log = restore_form.save(commit=False)
                log.organization = org
                log.tested_by = request.user
                log.save()
                messages.success(request, "Restore test logged.")
                return redirect("backup_and_dr")

    return render(
        request,
        "backup_dr/overview.html",
        {
            "organization": org,
            "backups": backups,
            "restore_tests": restore_tests,
            "backup_form": backup_form,
            "restore_form": restore_form,
        },
    )


# ------------------------------------------------------------------
# Module 6: Compliance & Audit Evidence
# ------------------------------------------------------------------
@login_required
@require_org_access()
def compliance_register(request):
    org = request.active_org
    controls = ComplianceControl.objects.filter(organization=org).select_related("owner")
    form = ComplianceControlForm(organization=org)

    if request.method == "POST" and request.active_org_role in WRITE_ROLES:
        form = ComplianceControlForm(request.POST, request.FILES, organization=org)
        if form.is_valid():
            ctrl = form.save(commit=False)
            ctrl.organization = org
            ctrl.save()
            messages.success(request, f"Control {ctrl.control_code} saved.")
            return redirect("compliance_register")

    return render(request, "compliance/register.html", {"organization": org, "controls": controls, "form": form})


# ------------------------------------------------------------------
# Module 8: Automated Branded PDF Reports
# ------------------------------------------------------------------
@login_required
@require_org_access()
def reports_center(request):
    org = request.active_org
    reports = GeneratedReport.objects.filter(organization=org)
    if request.method == "POST" and request.active_org_role in WRITE_ROLES:
        report = generate_organization_pdf_report(org, generated_by=request.user)
        messages.success(request, f"Report '{report.title}' generated.")
        return redirect("reports_center")

    return render(request, "reports/center.html", {"organization": org, "reports": reports})


@login_required
@require_org_access()
def download_report_pdf(request, report_id):
    report = get_object_or_404(GeneratedReport, pk=report_id, organization=request.active_org)
    if not report.pdf_file:
        raise Http404("PDF file unavailable.")
    return FileResponse(report.pdf_file.open("rb"), as_attachment=True, filename=report.pdf_file.name.split("/")[-1])