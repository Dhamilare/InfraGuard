from celery import shared_task
from django.core.mail import send_mail
from django.conf import settings
from .models import AssessmentFinding, DomainSSLCertificate, Microsoft365Connection, Organization
from .services import check_ssl_certificate, run_m365_graph_assessment


@shared_task
def check_all_certificates_and_domains():
    for cert in DomainSSLCertificate.objects.select_related("organization").all():
        check_ssl_certificate(cert)


@shared_task
def trigger_m365_assessment_task(connection_id, user_id=None):
    conn = Microsoft365Connection.objects.select_related("organization").filter(pk=connection_id, is_active=True).first()
    if conn:
        run_m365_graph_assessment(conn)


@shared_task
def send_daily_critical_digests():
    for org in Organization.objects.filter(is_active=True):
        criticals = AssessmentFinding.objects.filter(
            organization=org,
            severity=AssessmentFinding.Severity.CRITICAL,
            status__in=[AssessmentFinding.Status.OPEN, AssessmentFinding.Status.IN_PROGRESS],
        )
        if not criticals.exists() or not org.technical_contact_email:
            continue

        lines = [f"- {f.title} ({f.get_category_display()})" for f in criticals[:15]]
        body = (
            f"Hello {org.technical_contact_name},\n\n"
            f"InfraGuard detected {criticals.count()} open CRITICAL IT resilience finding(s) for {org.name}:\n\n"
            + "\n".join(lines)
            + "\n\nLog in to InfraGuard to review impact and PowerShell remediation commands."
        )
        send_mail(
            subject=f"[InfraGuard Alert] {criticals.count()} Critical Findings — {org.name}",
            message=body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[org.technical_contact_email],
            fail_silently=True,
        )