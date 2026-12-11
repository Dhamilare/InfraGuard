from django import forms
from django.core.exceptions import ValidationError
from allauth.account.forms import (
    ChangePasswordForm,
    LoginForm,
    ResetPasswordForm,
    ResetPasswordKeyForm,
    SetPasswordForm,
    SignupForm,
)
from .models import (
    AssessmentAgentToken,
    AssessmentFinding,
    BackupJobRecord,
    ComplianceControl,
    DomainSSLCertificate,
    InfrastructureAsset,
    Microsoft365Connection,
    MspTechnicianAssignment,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    RestoreTestLog,
)


def _apply_control_classes(form):
    base_input = (
        "w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 "
        "placeholder-slate-400 shadow-xs transition duration-150 "
        "focus:border-blue-600 focus:outline-none focus:ring-4 focus:ring-blue-600/10 "
        "disabled:cursor-not-allowed disabled:bg-slate-100 disabled:text-slate-500"
    )
    for _, field in form.fields.items():
        widget = field.widget
        if isinstance(widget, forms.CheckboxInput):
            widget.attrs["class"] = (
                "h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-600/20 cursor-pointer"
            )
        elif isinstance(widget, forms.Select):
            widget.attrs["class"] = base_input
        elif isinstance(widget, forms.Textarea):
            widget.attrs["class"] = base_input
            widget.attrs.setdefault("rows", 3)
        elif isinstance(widget, forms.ClearableFileInput):
            widget.attrs["class"] = (
                "block w-full text-sm text-slate-600 file:mr-3 file:rounded-lg file:border-0 "
                "file:bg-slate-100 file:px-3.5 file:py-2 file:text-xs file:font-semibold file:text-slate-700 "
                "hover:file:bg-slate-200"
            )
        else:
            widget.attrs["class"] = base_input


# ------------------------------------------------------------------
# Custom Authentication & Password Reset Forms (Overrides Allauth/Django)
# ------------------------------------------------------------------
class CustomLoginForm(LoginForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if "login" in self.fields:
            self.fields["login"].label = "Work Email"
            self.fields["login"].widget.attrs.update({"placeholder": "you@company.com.ng", "autocomplete": "email"})
        if "password" in self.fields:
            self.fields["password"].widget.attrs.update({"placeholder": "Enter your password"})
        _apply_control_classes(self)


class CustomSignupForm(SignupForm):
    first_name = forms.CharField(max_length=100, required=True)
    last_name = forms.CharField(max_length=100, required=True)
    job_title = forms.CharField(max_length=120, required=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].label = "Work Email"
        self.fields["email"].widget.attrs.update({"placeholder": "you@company.com.ng"})
        _apply_control_classes(self)

    def save(self, request):
        user = super().save(request)
        user.first_name = self.cleaned_data["first_name"]
        user.last_name = self.cleaned_data["last_name"]
        user.job_title = self.cleaned_data.get("job_title", "")
        user.save(update_fields=["first_name", "last_name", "job_title"])
        return user


class CustomResetPasswordForm(ResetPasswordForm):
    """Custom password reset request form (replaces Django/Allauth default)."""

    confirm_notice = forms.BooleanField(
        required=True,
        label="I confirm this is my registered InfraGuard work email address.",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].label = "Registered Email Address"
        self.fields["email"].widget.attrs.update({"placeholder": "name@organization.com"})
        _apply_control_classes(self)


class CustomResetPasswordKeyForm(ResetPasswordKeyForm):
    """Custom new-password form when clicking reset link."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["password1"].label = "New Password (min 10 characters)"
        self.fields["password2"].label = "Confirm New Password"
        _apply_control_classes(self)


class CustomChangePasswordForm(ChangePasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


class CustomSetPasswordForm(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


# ------------------------------------------------------------------
# Organization Creation & Immutable-Name Branding Update Forms
# ------------------------------------------------------------------
class OrganizationCreateForm(forms.ModelForm):
    class Meta:
        model = Organization
        fields = [
            "name",
            "org_type",
            "industry",
            "technical_contact_name",
            "technical_contact_email",
            "technical_contact_phone",
            "city",
            "country",
            "website",
            "logo",
            "theme_preset",
            "primary_color",
            "accent_color",
            "font_family",
        ]

    def __init__(self, *args, allow_msp_customer=False, parent_msp=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.parent_msp = parent_msp
        if not allow_msp_customer:
            self.fields["org_type"].choices = Organization.OrgType.choices
        else:
            # Customer created under an MSP must be STANDARD
            self.fields["org_type"].initial = Organization.OrgType.STANDARD
            self.fields["org_type"].disabled = True
        _apply_control_classes(self)


class OrganizationUpdateForm(forms.ModelForm):
    """
    Updates technical contacts, light theme presets, font, and logo.
    Explicitly locks `name` so it cannot be changed after creation.
    """

    class Meta:
        model = Organization
        fields = [
            "name",
            "industry",
            "technical_contact_name",
            "technical_contact_email",
            "technical_contact_phone",
            "address",
            "city",
            "country",
            "website",
            "logo",
            "theme_preset",
            "primary_color",
            "accent_color",
            "font_family",
            "report_footer_note",
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["name"].disabled = True
        self.fields["name"].help_text = "Organization name is permanent and cannot be modified."
        _apply_control_classes(self)

    def clean_name(self):
        return self.instance.name


class OrganizationInvitationForm(forms.ModelForm):
    class Meta:
        model = OrganizationInvitation
        fields = ["email", "role"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


class MspTechnicianAssignmentForm(forms.ModelForm):
    class Meta:
        model = MspTechnicianAssignment
        fields = ["technician", "customer_organization"]

    def __init__(self, *args, msp_org=None, **kwargs):
        super().__init__(*args, **kwargs)
        if msp_org:
            tech_user_ids = OrganizationMembership.objects.filter(
                organization=msp_org,
                role=OrganizationMembership.Role.MSP_TECH,
                is_active=True,
            ).values_list("user_id", flat=True)
            self.fields["technician"].queryset = self.fields["technician"].queryset.filter(id__in=tech_user_ids)
            self.fields["customer_organization"].queryset = Organization.objects.filter(parent_msp=msp_org, is_active=True)
        _apply_control_classes(self)


# ------------------------------------------------------------------
# Core Module Forms
# ------------------------------------------------------------------
class InfrastructureAssetForm(forms.ModelForm):
    class Meta:
        model = InfrastructureAsset
        fields = [
            "name",
            "asset_type",
            "hostname_or_identifier",
            "ip_address",
            "operating_system",
            "os_version",
            "location_branch",
            "owner_name",
            "criticality",
            "lifecycle_status",
            "warranty_or_eol_date",
            "patch_status",
            "notes",
        ]
        widgets = {
            "warranty_or_eol_date": forms.DateInput(attrs={"type": "date"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


class DomainSSLCertificateForm(forms.ModelForm):
    class Meta:
        model = DomainSSLCertificate
        fields = ["domain_name", "port", "domain_expiry_date"]
        widgets = {"domain_expiry_date": forms.DateInput(attrs={"type": "date"})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


class Microsoft365ConnectionForm(forms.ModelForm):
    client_secret = forms.CharField(
        widget=forms.PasswordInput(render_value=False),
        required=True,
        help_text="Read-only App Registration Secret (encrypted before storage).",
    )

    class Meta:
        model = Microsoft365Connection
        fields = ["tenant_id", "tenant_domain", "client_id", "is_active"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance and self.instance.pk:
            self.fields["client_secret"].required = False
            self.fields["client_secret"].help_text = "Leave blank to keep existing encrypted secret."
        _apply_control_classes(self)


class AgentTokenCreateForm(forms.ModelForm):
    class Meta:
        model = AssessmentAgentToken
        fields = ["name"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_control_classes(self)


class FindingUpdateForm(forms.ModelForm):
    class Meta:
        model = AssessmentFinding
        fields = ["status", "severity", "assigned_to", "due_date", "resolution_notes"]
        widgets = {"due_date": forms.DateInput(attrs={"type": "date"})}

    def __init__(self, *args, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        if organization:
            member_ids = OrganizationMembership.objects.filter(
                organization=organization, is_active=True
            ).values_list("user_id", flat=True)
            self.fields["assigned_to"].queryset = self.fields["assigned_to"].queryset.filter(id__in=member_ids)
        _apply_control_classes(self)


class BackupJobRecordForm(forms.ModelForm):
    class Meta:
        model = BackupJobRecord
        fields = [
            "asset",
            "workload_name",
            "backup_vendor",
            "rpo_hours",
            "rto_hours",
            "storage_location",
            "is_immutable",
            "last_backup_at",
            "status",
            "notes",
        ]
        widgets = {"last_backup_at": forms.DateTimeInput(attrs={"type": "datetime-local"})}

    def __init__(self, *args, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        if organization:
            self.fields["asset"].queryset = InfrastructureAsset.objects.filter(organization=organization)
        _apply_control_classes(self)


class RestoreTestLogForm(forms.ModelForm):
    class Meta:
        model = RestoreTestLog
        fields = ["backup_job", "test_date", "outcome", "recovery_duration_minutes", "evidence_file", "observations"]
        widgets = {"test_date": forms.DateInput(attrs={"type": "date"})}

    def __init__(self, *args, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        if organization:
            self.fields["backup_job"].queryset = BackupJobRecord.objects.filter(organization=organization)
        _apply_control_classes(self)


class ComplianceControlForm(forms.ModelForm):
    class Meta:
        model = ComplianceControl
        fields = [
            "framework",
            "control_code",
            "title",
            "requirement_summary",
            "status",
            "owner",
            "evidence_file",
            "evidence_notes",
            "review_due_date",
        ]
        widgets = {"review_due_date": forms.DateInput(attrs={"type": "date"})}

    def __init__(self, *args, organization=None, **kwargs):
        super().__init__(*args, **kwargs)
        if organization:
            member_ids = OrganizationMembership.objects.filter(
                organization=organization, is_active=True
            ).values_list("user_id", flat=True)
            self.fields["owner"].queryset = self.fields["owner"].queryset.filter(id__in=member_ids)
        _apply_control_classes(self)