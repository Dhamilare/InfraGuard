import hashlib
import secrets
import uuid
from django.conf import settings
from django.contrib.auth.models import AbstractUser, BaseUserManager
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone
from django.utils.text import slugify


HEX_COLOR_VALIDATOR = RegexValidator(
    regex=r"^#[0-9A-Fa-f]{6}$",
    message="Enter a valid 6-digit hex color (e.g., #1D4ED8).",
)


class UserManager(BaseUserManager):
    use_in_migrations = True

    def _create_user(self, email, password, **extra_fields):
        if not email:
            raise ValueError("An email address is required.")
        email = self.normalize_email(email).lower()
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        return self._create_user(email, password, **extra_fields)

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        if not extra_fields.get("is_staff") or not extra_fields.get("is_superuser"):
            raise ValueError("Superuser must have is_staff=True and is_superuser=True.")
        return self._create_user(email, password, **extra_fields)


class User(AbstractUser):
    """Email-first user model compatible with Django Allauth & Google OAuth."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    username = None
    email = models.EmailField("Email address", unique=True)
    first_name = models.CharField(max_length=100)
    last_name = models.CharField(max_length=100)
    job_title = models.CharField(max_length=120, blank=True)
    phone_number = models.CharField(max_length=30, blank=True)
    active_organization = models.ForeignKey(
        "Organization",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="active_users",
    )

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["first_name", "last_name"]

    objects = UserManager()

    class Meta:
        ordering = ["first_name", "last_name"]

    @property
    def full_name(self):
        return f"{self.first_name} {self.last_name}".strip() or self.email

    def __str__(self):
        return self.email


class Organization(models.Model):
    """
    Multi-tenant Organization entity.
    - Supports both standalone organizations and MSPs managing customer organizations.
    - Organization `name` CANNOT be changed once created.
    - Only light themes are permitted.
    """

    class OrgType(models.TextChoices):
        STANDARD = "STANDARD", "Business / Internal IT Organization"
        MSP = "MSP", "Managed Service Provider (MSP)"

    class Industry(models.TextChoices):
        FINANCE = "FINANCE", "Financial Services / Fintech / MFB"
        HEALTHCARE = "HEALTHCARE", "Healthcare / Hospital"
        EDUCATION = "EDUCATION", "Education / School"
        RETAIL = "RETAIL", "Retail / Pharmacy / Logistics"
        TECH = "TECH", "Technology / MSP"
        PROFESSIONAL = "PROFESSIONAL", "Professional Services / Legal"
        OTHER = "OTHER", "Other"

    # Light themes only — no dark themes
    class ThemePreset(models.TextChoices):
        CORPORATE_BLUE = "corporate_blue", "Corporate Blue (Light)"
        EMERALD_TRUST = "emerald_trust", "Emerald Trust (Light)"
        INDIGO_SHIELD = "indigo_shield", "Indigo Shield (Light)"
        SLATE_CLEAN = "slate_clean", "Clean Slate (Light)"
        CRIMSON_GUARD = "crimson_guard", "Crimson Guard (Light)"

    class FontFamily(models.TextChoices):
        INTER = "Inter", "Inter (Google Font)"
        PLUS_JAKARTA = "Plus Jakarta Sans", "Plus Jakarta Sans (Google Font)"
        DM_SANS = "DM Sans", "DM Sans (Google Font)"
        IBM_PLEX = "IBM Plex Sans", "IBM Plex Sans (Google Font)"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=180, unique=True, help_text="Permanent organization name (cannot be changed later).")
    slug = models.SlugField(max_length=200, unique=True, blank=True)
    org_type = models.CharField(max_length=20, choices=OrgType.choices, default=OrgType.STANDARD)
    industry = models.CharField(max_length=30, choices=Industry.choices, default=Industry.OTHER)
    parent_msp = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="managed_customers",
        limit_choices_to={"org_type": OrgType.MSP},
    )

    # Editable Contact & Profile Fields
    technical_contact_name = models.CharField(max_length=150)
    technical_contact_email = models.EmailField()
    technical_contact_phone = models.CharField(max_length=30, blank=True)
    address = models.TextField(blank=True)
    city = models.CharField(max_length=100, default="Lagos")
    country = models.CharField(max_length=100, default="Nigeria")
    website = models.URLField(blank=True)

    # Editable Light-Only Branding Fields
    logo = models.ImageField(upload_to="org_logos/", null=True, blank=True)
    theme_preset = models.CharField(max_length=30, choices=ThemePreset.choices, default=ThemePreset.CORPORATE_BLUE)
    primary_color = models.CharField(max_length=7, default="#1D4ED8", validators=[HEX_COLOR_VALIDATOR])
    accent_color = models.CharField(max_length=7, default="#0F766E", validators=[HEX_COLOR_VALIDATOR])
    font_family = models.CharField(max_length=40, choices=FontFamily.choices, default=FontFamily.INTER)
    report_footer_note = models.CharField(
        max_length=255,
        default="Confidential — Generated by InfraGuard IT Resilience Platform",
    )

    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._original_name = self.name

    def clean(self):
        super().clean()
        if self.pk and self._original_name and self.name != self._original_name:
            raise ValidationError({"name": "Organization name is permanent and cannot be changed after creation."})
        if self.parent_msp and self.parent_msp_id == self.id:
            raise ValidationError({"parent_msp": "An organization cannot be its own managing MSP."})
        if self.parent_msp and self.parent_msp.org_type != self.OrgType.MSP:
            raise ValidationError({"parent_msp": "Selected parent organization must be an MSP."})

    def save(self, *args, **kwargs):
        if self.pk:
            # Enforce immutability at DB persistence level as well
            existing_name = Organization.objects.filter(pk=self.pk).values_list("name", flat=True).first()
            if existing_name and self.name != existing_name:
                raise ValidationError("Organization name cannot be modified after creation.")
        if not self.slug:
            base_slug = slugify(self.name)[:180] or str(uuid.uuid4())[:8]
            slug = base_slug
            counter = 1
            while Organization.objects.filter(slug=slug).exclude(pk=self.pk).exists():
                slug = f"{base_slug}-{counter}"
                counter += 1
            self.slug = slug
        super().save(*args, **kwargs)
        self._original_name = self.name

    def __str__(self):
        return self.name


class OrganizationMembership(models.Model):
    class Role(models.TextChoices):
        ORG_ADMIN = "ORG_ADMIN", "Organization Admin"
        MSP_ADMIN = "MSP_ADMIN", "MSP Administrator"
        MSP_TECH = "MSP_TECH", "MSP Technician"
        AUDITOR = "AUDITOR", "Compliance / Security Auditor"
        VIEWER = "VIEWER", "Read-Only Viewer"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships")
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="memberships")
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.ORG_ADMIN)
    is_active = models.BooleanField(default=True)
    joined_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("user", "organization")
        ordering = ["organization__name", "user__email"]

    def __str__(self):
        return f"{self.user.email} -> {self.organization.name} ({self.role})"


class MspTechnicianAssignment(models.Model):
    """Restricts an MSP technician to ONLY explicitly assigned customer organizations."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    msp_organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="tech_assignments_as_msp")
    technician = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="assigned_customers")
    customer_organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="assigned_technicians")
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="granted_assignments",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("msp_organization", "technician", "customer_organization")

    def clean(self):
        if self.customer_organization.parent_msp_id != self.msp_organization_id:
            raise ValidationError("Customer organization does not belong to this MSP.")

    def __str__(self):
        return f"{self.technician.email} -> {self.customer_organization.name}"


class OrganizationInvitation(models.Model):
    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        ACCEPTED = "ACCEPTED", "Accepted"
        EXPIRED = "EXPIRED", "Expired"
        REVOKED = "REVOKED", "Revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="invitations")
    email = models.EmailField()
    role = models.CharField(max_length=20, choices=OrganizationMembership.Role.choices, default=OrganizationMembership.Role.VIEWER)
    token = models.CharField(max_length=64, unique=True, default=secrets.token_urlsafe)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    invited_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timezone.timedelta(days=7)
        super().save(*args, **kwargs)

    @property
    def is_valid(self):
        return self.status == self.Status.PENDING and self.expires_at > timezone.now()

    def __str__(self):
        return f"Invite {self.email} -> {self.organization.name}"


# ------------------------------------------------------------------
# Module 2: Infrastructure Asset & Certificate Register
# ------------------------------------------------------------------
class InfrastructureAsset(models.Model):
    class AssetType(models.TextChoices):
        SERVER = "SERVER", "Server (Physical / VM)"
        DOMAIN_CONTROLLER = "DOMAIN_CONTROLLER", "Active Directory Domain Controller"
        ENDPOINT = "ENDPOINT", "Workstation / Endpoint"
        NETWORK = "NETWORK", "Firewall / Router / Switch"
        CLOUD = "CLOUD", "Azure / Cloud Resource"
        M365_TENANT = "M365_TENANT", "Microsoft 365 Tenant"
        SOFTWARE = "SOFTWARE", "Critical Application / License"

    class Criticality(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"

    class LifecycleStatus(models.TextChoices):
        ACTIVE = "ACTIVE", "Active / Supported"
        AGING = "AGING", "Approaching End-of-Support"
        EOL = "EOL", "End of Life / Unsupported"
        DECOMMISSIONED = "DECOMMISSIONED", "Decommissioned"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="assets")
    name = models.CharField(max_length=160)
    asset_type = models.CharField(max_length=30, choices=AssetType.choices)
    hostname_or_identifier = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    operating_system = models.CharField(max_length=150, blank=True)
    os_version = models.CharField(max_length=100, blank=True)
    location_branch = models.CharField(max_length=120, blank=True, help_text="e.g., Lagos HQ, Abuja Branch, Azure West Europe")
    owner_name = models.CharField(max_length=120, blank=True)
    criticality = models.CharField(max_length=15, choices=Criticality.choices, default=Criticality.MEDIUM)
    lifecycle_status = models.CharField(max_length=20, choices=LifecycleStatus.choices, default=LifecycleStatus.ACTIVE)
    warranty_or_eol_date = models.DateField(null=True, blank=True)
    patch_status = models.CharField(max_length=60, blank=True, default="Unknown")
    last_assessed_at = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-criticality", "name"]

    def __str__(self):
        return f"{self.name} ({self.organization.name})"


class DomainSSLCertificate(models.Model):
    class MonitorStatus(models.TextChoices):
        HEALTHY = "HEALTHY", "Healthy"
        WARNING = "WARNING", "Expiring Soon"
        EXPIRED = "EXPIRED", "Expired / Error"
        UNKNOWN = "UNKNOWN", "Not Checked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="certificates")
    domain_name = models.CharField(max_length=255, help_text="e.g., portal.company.com.ng")
    port = models.PositiveIntegerField(default=443)
    issuer = models.CharField(max_length=200, blank=True)
    ssl_expiry_date = models.DateTimeField(null=True, blank=True)
    domain_expiry_date = models.DateField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=MonitorStatus.choices, default=MonitorStatus.UNKNOWN)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ("organization", "domain_name", "port")
        ordering = ["ssl_expiry_date", "domain_name"]

    @property
    def days_to_ssl_expiry(self):
        if not self.ssl_expiry_date:
            return None
        return (self.ssl_expiry_date - timezone.now()).days

    def __str__(self):
        return f"{self.domain_name}:{self.port}"


# ------------------------------------------------------------------
# Module 3 & 4: Microsoft 365 Read-Only Connection & Agent Tokens
# ------------------------------------------------------------------
class Microsoft365Connection(models.Model):
    """
    Stores least-privilege read-only Graph API application config.
    Never stores user/global admin passwords.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.OneToOneField(Organization, on_delete=models.CASCADE, related_name="m365_connection")
    tenant_id = models.CharField(max_length=64)
    tenant_domain = models.CharField(max_length=150, help_text="e.g., company.onmicrosoft.com")
    client_id = models.CharField(max_length=64)
    encrypted_client_secret = models.TextField(help_text="Encrypted at rest using Fernet.")
    is_active = models.BooleanField(default=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_sync_status = models.CharField(max_length=50, default="Never Synced")
    total_users = models.PositiveIntegerField(default=0)
    mfa_enabled_users = models.PositiveIntegerField(default=0)
    risky_or_dormant_accounts = models.PositiveIntegerField(default=0)
    secure_score_percent = models.DecimalField(max_digits=5, decimal_places=2, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def mfa_coverage_percent(self):
        if not self.total_users:
            return 0
        return round((self.mfa_enabled_users / self.total_users) * 100, 1)

    def __str__(self):
        return f"M365 ({self.tenant_domain}) - {self.organization.name}"


class AssessmentAgentToken(models.Model):
    """Hashed ingestion token for PowerShell AD/Windows Assessment Collector."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="agent_tokens")
    name = models.CharField(max_length=120, help_text="e.g., Lagos-HQ-DC01 Collector")
    token_prefix = models.CharField(max_length=16, editable=False)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def generate_token(cls, organization, name, created_by=None):
        raw_token = f"ig_{secrets.token_urlsafe(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        obj = cls.objects.create(
            organization=organization,
            name=name,
            token_prefix=raw_token[:12],
            token_hash=token_hash,
            created_by=created_by,
        )
        return obj, raw_token

    @classmethod
    def verify_raw_token(cls, raw_token):
        if not raw_token:
            return None
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        return cls.objects.select_related("organization").filter(token_hash=token_hash, is_active=True).first()

    def __str__(self):
        return f"{self.name} ({self.token_prefix}...)"


# ------------------------------------------------------------------
# Module 3, 4 & 7: Assessment Engine, Findings & Remediation Workflows
# ------------------------------------------------------------------
class AssessmentRun(models.Model):
    class AssessmentSource(models.TextChoices):
        M365_GRAPH = "M365_GRAPH", "Microsoft 365 Graph API"
        WINDOWS_AD_PS = "WINDOWS_AD_PS", "Windows Server / Active Directory (PowerShell)"
        SSL_DOMAIN = "SSL_DOMAIN", "SSL & Domain Check"
        BACKUP_AUDIT = "BACKUP_AUDIT", "Backup & DR Audit"
        MANUAL = "MANUAL", "Manual Assessment"

    class RunStatus(models.TextChoices):
        RUNNING = "RUNNING", "Running"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="assessment_runs")
    source = models.CharField(max_length=30, choices=AssessmentSource.choices)
    status = models.CharField(max_length=20, choices=RunStatus.choices, default=RunStatus.RUNNING)
    triggered_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    health_score = models.PositiveSmallIntegerField(default=100)
    summary_text = models.TextField(blank=True)
    raw_payload = models.JSONField(default=dict, blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"{self.organization.name} - {self.get_source_display()} ({self.started_at:%Y-%m-%d})"


class AssessmentFinding(models.Model):
    class Category(models.TextChoices):
        ACTIVE_DIRECTORY = "ACTIVE_DIRECTORY", "Active Directory"
        M365_IDENTITY = "M365_IDENTITY", "Microsoft 365 & Identity"
        ENDPOINT_PATCHING = "ENDPOINT_PATCHING", "Server & Endpoint Patching"
        SSL_DOMAIN = "SSL_DOMAIN", "SSL & Domain Expiry"
        BACKUP_DR = "BACKUP_DR", "Backup & Disaster Recovery"
        ACCESS_PRIVILEGE = "ACCESS_PRIVILEGE", "Privileged Accounts & MFA"
        COMPLIANCE = "COMPLIANCE", "Compliance & Policy"

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"
        INFO = "INFO", "Healthy / Informational"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        RESOLVED = "RESOLVED", "Resolved"
        ACCEPTED_RISK = "ACCEPTED_RISK", "Accepted Risk"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="findings")
    assessment_run = models.ForeignKey(AssessmentRun, on_delete=models.SET_NULL, null=True, blank=True, related_name="findings")
    asset = models.ForeignKey(InfrastructureAsset, on_delete=models.SET_NULL, null=True, blank=True, related_name="findings")

    rule_code = models.CharField(max_length=60, blank=True, help_text="Stable rule ID for deduplication, e.g., AD-REP-001")
    title = models.CharField(max_length=220)
    category = models.CharField(max_length=30, choices=Category.choices)
    severity = models.CharField(max_length=15, choices=Severity.choices, default=Severity.MEDIUM)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)

    description = models.TextField()
    potential_impact = models.TextField(help_text="Business and technical risk if left unresolved.")
    recommended_actions = models.TextField(help_text="Step-by-step remediation workflow.")
    powershell_command = models.TextField(blank=True, help_text="Copy-paste diagnostic or remediation PowerShell snippet.")
    evidence_data = models.JSONField(default=dict, blank=True)

    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_findings",
    )
    due_date = models.DateField(null=True, blank=True)
    resolution_notes = models.TextField(blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.severity}] {self.title}"


# ------------------------------------------------------------------
# Module 5: Backup & Disaster Recovery
# ------------------------------------------------------------------
class BackupJobRecord(models.Model):
    class BackupStatus(models.TextChoices):
        HEALTHY = "HEALTHY", "Healthy"
        WARNING = "WARNING", "Warning / Delayed"
        FAILED = "FAILED", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="backup_records")
    asset = models.ForeignKey(InfrastructureAsset, on_delete=models.SET_NULL, null=True, blank=True, related_name="backup_records")
    workload_name = models.CharField(max_length=160, help_text="e.g., ERP Database, File Server, M365 Mailboxes")
    backup_vendor = models.CharField(max_length=100, help_text="e.g., Veeam, Acronis, Azure Backup, Synology")
    rpo_hours = models.PositiveIntegerField(default=24, help_text="Recovery Point Objective (hours)")
    rto_hours = models.PositiveIntegerField(default=4, help_text="Recovery Time Objective (hours)")
    storage_location = models.CharField(max_length=150, help_text="e.g., Azure Blob + Offsite NAS")
    is_immutable = models.BooleanField(default=False)
    last_backup_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=20, choices=BackupStatus.choices, default=BackupStatus.HEALTHY)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.workload_name} ({self.backup_vendor})"


class RestoreTestLog(models.Model):
    class Outcome(models.TextChoices):
        PASSED = "PASSED", "Passed"
        PARTIAL = "PARTIAL", "Passed with Issues"
        FAILED = "FAILED", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="restore_tests")
    backup_job = models.ForeignKey(BackupJobRecord, on_delete=models.CASCADE, related_name="restore_tests")
    tested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    test_date = models.DateField(default=timezone.localdate)
    outcome = models.CharField(max_length=15, choices=Outcome.choices)
    recovery_duration_minutes = models.PositiveIntegerField(default=0)
    evidence_file = models.FileField(upload_to="dr_evidence/", null=True, blank=True)
    observations = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-test_date"]

    def __str__(self):
        return f"Restore Test: {self.backup_job.workload_name} ({self.outcome})"


# ------------------------------------------------------------------
# Module 6: Compliance & Audit (NDPA / ISO / Internal Controls)
# ------------------------------------------------------------------
class ComplianceControl(models.Model):
    class Framework(models.TextChoices):
        NDPA = "NDPA", "Nigeria Data Protection Act (NDPA / GAID)"
        CIS = "CIS", "CIS Essential Cyber Hygiene"
        ISO27001 = "ISO27001", "ISO/IEC 27001 Baseline"
        CBN_IT = "CBN_IT", "Financial Services IT Resilience"

    class ControlStatus(models.TextChoices):
        NOT_STARTED = "NOT_STARTED", "Not Started"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        COMPLIANT = "COMPLIANT", "Compliant"
        NON_COMPLIANT = "NON_COMPLIANT", "Non-Compliant"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="compliance_controls")
    framework = models.CharField(max_length=20, choices=Framework.choices, default=Framework.NDPA)
    control_code = models.CharField(max_length=40, help_text="e.g., NDPA-SEC-01")
    title = models.CharField(max_length=220)
    requirement_summary = models.TextField()
    status = models.CharField(max_length=20, choices=ControlStatus.choices, default=ControlStatus.NOT_STARTED)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    evidence_file = models.FileField(upload_to="compliance_evidence/", null=True, blank=True)
    evidence_notes = models.TextField(blank=True)
    review_due_date = models.DateField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("organization", "framework", "control_code")
        ordering = ["framework", "control_code"]

    def __str__(self):
        return f"{self.control_code}: {self.title}"


# ------------------------------------------------------------------
# Module 8: Generated Reports & Audit Activity Trail
# ------------------------------------------------------------------
class GeneratedReport(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="reports")
    title = models.CharField(max_length=200)
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    health_score_snapshot = models.PositiveSmallIntegerField(default=0)
    pdf_file = models.FileField(upload_to="generated_reports/", null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.title} ({self.created_at:%Y-%m-%d})"


class AuditLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="audit_logs", null=True, blank=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=120)
    detail = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.action} @ {self.created_at:%Y-%m-%d %H:%M}"