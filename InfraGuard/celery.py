import os
from celery import Celery
from celery.schedules import crontab

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "InfraGuard.settings")

app = Celery("infraguard")

app.config_from_object("django.conf:settings", namespace="CELERY")

# Auto-discovers core/tasks.py
app.autodiscover_tasks()

app.conf.beat_schedule = {
    "daily-ssl-domain-expiry-check": {
        "task": "core.tasks.check_all_certificates_and_domains",
        "schedule": crontab(hour=2, minute=0),
    },
    "daily-critical-findings-digest": {
        "task": "core.tasks.send_daily_critical_digests",
        "schedule": crontab(hour=7, minute=30),
    },
}