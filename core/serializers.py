from rest_framework import serializers
from .models import AssessmentFinding, InfrastructureAsset


class InfrastructureAssetSerializer(serializers.ModelSerializer):
    class Meta:
        model = InfrastructureAsset
        fields = [
            "id",
            "name",
            "asset_type",
            "hostname_or_identifier",
            "ip_address",
            "operating_system",
            "os_version",
            "location_branch",
            "criticality",
            "lifecycle_status",
            "last_assessed_at",
        ]


class AssessmentFindingSerializer(serializers.ModelSerializer):
    class Meta:
        model = AssessmentFinding
        fields = [
            "id",
            "rule_code",
            "title",
            "category",
            "severity",
            "status",
            "description",
            "potential_impact",
            "recommended_actions",
            "powershell_command",
            "created_at",
        ]


class WindowsADAgentIngestSerializer(serializers.Serializer):
    hostname = serializers.CharField(max_length=160)
    fqdn = serializers.CharField(max_length=255, required=False, allow_blank=True)
    os_name = serializers.CharField(max_length=150, required=False, default="Windows Server")
    os_version = serializers.CharField(max_length=100, required=False, allow_blank=True)
    is_domain_controller = serializers.BooleanField(default=False)
    ad_replication_healthy = serializers.BooleanField(default=True)
    failed_dc_partners = serializers.ListField(child=serializers.CharField(), required=False, default=list)
    domain_admins_count = serializers.IntegerField(required=False, default=0, min_value=0)
    pending_windows_updates = serializers.IntegerField(required=False, default=0, min_value=0)
    defender_enabled = serializers.BooleanField(required=False, default=True)