from django.urls import include, path, re_path
from rest_framework.routers import DefaultRouter
from . import api_views, views

router = DefaultRouter()
router.register("assets", api_views.AssetViewSet, basename="api-assets")
router.register("findings", api_views.FindingViewSet, basename="api-findings")

urlpatterns = [
    path("", views.landing_page, name="landing"),
    # Custom Auth & Custom Password Reset routes BEFORE allauth.urls (no Django default reset)
    path("accounts/login/", views.CustomLoginView.as_view(), name="account_login"),
    path("accounts/signup/", views.CustomSignupView.as_view(), name="account_signup"),
    path("accounts/password/change/", views.CustomPasswordChangeView.as_view(), name="account_change_password"),
    path("accounts/password/reset/", views.CustomPasswordResetView.as_view(), name="account_reset_password"),
    path("accounts/password/reset/done/", views.CustomPasswordResetDoneView.as_view(), name="account_reset_password_done"),
    re_path(
        r"^accounts/password/reset/key/(?P<uidb36>[0-9A-Za-z]+)-(?P<key>.+)/$",
        views.CustomPasswordResetFromKeyView.as_view(),
        name="account_reset_password_from_key",
    ),
    path(
        "accounts/password/reset/key/done/",
        views.CustomPasswordResetFromKeyDoneView.as_view(),
        name="account_reset_password_from_key_done",
    ),
    path("accounts/", include("allauth.urls")),
    # Organizations & Multi-Tenant Management
    path("organizations/onboarding/", views.organization_onboarding, name="organization_onboarding"),
    path("organizations/switch/<uuid:org_id>/", views.switch_organization, name="switch_organization"),
    path("organizations/settings/", views.organization_settings, name="organization_settings"),
    path("organizations/team/", views.team_and_invitations, name="team_management"),
    path("invitations/accept/<str:token>/", views.accept_invitation, name="accept_invitation"),
    # 8 InfraGuard Modules
    path("dashboard/", views.executive_dashboard, name="dashboard"),
    path("dashboard/charts-data/", views.dashboard_charts_data, name="dashboard_charts_data"),
    path("infrastructure/", views.asset_inventory, name="asset_inventory"),
    path("infrastructure/ssl/<uuid:cert_id>/check/", views.run_ssl_check_view, name="run_ssl_check"),
    path("assessments/integrations/", views.assessment_integrations, name="assessment_integrations"),
    path("assessments/m365/run/", views.run_m365_assessment_now, name="run_m365_assessment"),
    path("findings/", views.findings_register, name="findings_register"),
    path("findings/<uuid:finding_id>/", views.finding_detail, name="finding_detail"),
    path("backup-dr/", views.backup_and_dr, name="backup_and_dr"),
    path("compliance/", views.compliance_register, name="compliance_register"),
    path("reports/", views.reports_center, name="reports_center"),
    path("reports/<uuid:report_id>/download/", views.download_report_pdf, name="download_report_pdf"),
    # DRF + Agent Ingestion APIs
    path("api/v1/", include(router.urls)),
    path("api/v1/ingest/windows-ad/", api_views.WindowsADAgentIngestAPIView.as_view(), name="api_ingest_windows_ad"),

    path("infrastructure/asset/<uuid:asset_id>/delete/", views.asset_delete, name="asset_delete"),
    path("assessments/token/<uuid:token_id>/revoke/", views.revoke_agent_token, name="revoke_agent_token"),
    path("organizations/invitations/<uuid:invite_id>/revoke/", views.revoke_invitation, name="revoke_invitation"),
    path("compliance/seed-ndpa/", views.seed_ndpa_baseline, name="seed_ndpa_baseline"),
    path("compliance/<uuid:control_id>/status/", views.update_compliance_status, name="update_compliance_status"),
]