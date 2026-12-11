from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import AssessmentAgentToken, AssessmentFinding, AuditLog, InfrastructureAsset
from .permissions import IsOrganizationMember, get_active_organization
from .serializers import (
    AssessmentFindingSerializer,
    InfrastructureAssetSerializer,
    WindowsADAgentIngestSerializer,
)
from .services import evaluate_windows_ad_payload


class AssetViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = InfrastructureAssetSerializer
    permission_classes = [IsOrganizationMember]

    def get_queryset(self):
        org = get_active_organization(self.request)
        return InfrastructureAsset.objects.filter(organization=org)


class FindingViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = AssessmentFindingSerializer
    permission_classes = [IsOrganizationMember]

    def get_queryset(self):
        org = get_active_organization(self.request)
        return AssessmentFinding.objects.filter(organization=org)


class WindowsADAgentIngestAPIView(APIView):
    """
    Receives read-only telemetry from the PowerShell Assessment Collector.
    Authenticated via hashed X-InfraGuard-Token header.
    """

    permission_classes = [AllowAny]

    def post(self, request):
        raw_token = request.headers.get("X-InfraGuard-Token")
        agent_token = AssessmentAgentToken.verify_raw_token(raw_token)
        if not agent_token:
            return Response({"detail": "Invalid or revoked agent token."}, status=status.HTTP_401_UNAUTHORIZED)

        serializer = WindowsADAgentIngestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        agent_token.last_used_at = timezone.now()
        agent_token.save(update_fields=["last_used_at"])

        run = evaluate_windows_ad_payload(agent_token.organization, serializer.validated_data)
        AuditLog.objects.create(
            organization=agent_token.organization,
            action="AGENT_TELEMETRY_INGESTED",
            detail=f"Token '{agent_token.name}' submitted telemetry for {serializer.validated_data['hostname']}",
            ip_address=request.META.get("REMOTE_ADDR"),
        )
        return Response(
            {"status": "processed", "run_id": str(run.id), "health_score": run.health_score},
            status=status.HTTP_201_CREATED,
        )