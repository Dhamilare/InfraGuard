from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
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
    User,
)


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    ordering = ("email",)
    list_display = ("email", "first_name", "last_name", "active_organization", "is_staff", "is_active")
    search_fields = ("email", "first_name", "last_name")
    fieldsets = (
        (None, {"fields": ("email", "password")}),
        ("Personal Info", {"fields": ("first_name", "last_name", "job_title", "phone_number", "active_organization")}),
        ("Permissions", {"fields": ("is_active", "is_staff", "is_superuser", "groups", "user_permissions")}),
        ("Important Dates", {"fields": ("last_login", "date_joined")}),
    )
    add_fieldsets = (
        (None, {"classes": ("wide",), "fields": ("email", "first_name", "last_name", "password1", "password2")}),
    )


@admin.register(Organization)
class OrganizationAdmin(admin.ModelAdmin):
    list_display = ("name", "org_type", "parent_msp", "technical_contact_email", "theme_preset", "is_active")
    list_filter = ("org_type", "industry", "theme_preset", "is_active")
    search_fields = ("name", "technical_contact_email", "city")

    def get_readonly_fields(self, request, obj=None):
        # Enforce immutable Organization name in Django Admin after creation
        if obj is not None:
            return ("name", "slug", "created_at", "updated_at")
        return ("slug", "created_at", "updated_at")


@admin.register(OrganizationMembership)
class OrganizationMembershipAdmin(admin.ModelAdmin):
    list_display = ("user", "organization", "role", "is_active", "joined_at")
    list_filter = ("role", "is_active")
    search_fields = ("user__email", "organization__name")


@admin.register(MspTechnicianAssignment)
class MspTechnicianAssignmentAdmin(admin.ModelAdmin):
    list_display = ("technician", "msp_organization", "customer_organization", "created_at")


@admin.register(OrganizationInvitation)
class OrganizationInvitationAdmin(admin.ModelAdmin):
    list_display = ("email", "organization", "role", "status", "expires_at")
    list_filter = ("status", "role")


@admin.register(InfrastructureAsset)
class InfrastructureAssetAdmin(admin.ModelAdmin):
    list_display = ("name", "organization", "asset_type", "criticality", "lifecycle_status", "last_assessed_at")
    list_filter = ("asset_type", "criticality", "lifecycle_status")
    search_fields = ("name", "hostname_or_identifier", "organization__name")


@admin.register(DomainSSLCertificate)
class DomainSSLCertificateAdmin(admin.ModelAdmin):
    list_display = ("domain_name", "organization", "status", "ssl_expiry_date", "last_checked_at")
    list_filter = ("status",)


@admin.register(Microsoft365Connection)
class Microsoft365ConnectionAdmin(admin.ModelAdmin):
    list_display = ("organization", "tenant_domain", "total_users", "mfa_enabled_users", "last_sync_status", "last_sync_at")
    exclude = ("encrypted_client_secret",)


@admin.register(AssessmentAgentToken)
class AssessmentAgentTokenAdmin(admin.ModelAdmin):
    list_display = ("name", "organization", "token_prefix", "is_active", "last_used_at")
    readonly_fields = ("token_prefix", "token_hash", "last_used_at", "created_at")


@admin.register(AssessmentRun)
class AssessmentRunAdmin(admin.ModelAdmin):
    list_display = ("organization", "source", "status", "health_score", "started_at")
    list_filter = ("source", "status")


@admin.register(AssessmentFinding)
class AssessmentFindingAdmin(admin.ModelAdmin):
    list_display = ("title", "organization", "category", "severity", "status", "assigned_to", "created_at")
    list_filter = ("severity", "status", "category")
    search_fields = ("title", "rule_code", "organization__name")


@admin.register(BackupJobRecord)
class BackupJobRecordAdmin(admin.ModelAdmin):
    list_display = ("workload_name", "organization", "backup_vendor", "status", "is_immutable", "last_backup_at")
    list_filter = ("status", "is_immutable")


@admin.register(RestoreTestLog)
class RestoreTestLogAdmin(admin.ModelAdmin):
    list_display = ("backup_job", "organization", "test_date", "outcome", "recovery_duration_minutes")


@admin.register(ComplianceControl)
class ComplianceControlAdmin(admin.ModelAdmin):
    list_display = ("control_code", "title", "organization", "framework", "status", "review_due_date")
    list_filter = ("framework", "status")


@admin.register(GeneratedReport)
class GeneratedReportAdmin(admin.ModelAdmin):
    list_display = ("title", "organization", "health_score_snapshot", "generated_by", "created_at")


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("action", "organization", "actor", "ip_address", "created_at")
    readonly_fields = ("organization", "actor", "action", "detail", "ip_address", "created_at")