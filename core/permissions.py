from functools import wraps
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from rest_framework.permissions import BasePermission
from .models import MspTechnicianAssignment, Organization, OrganizationMembership


ADMIN_ROLES = {
    OrganizationMembership.Role.ORG_ADMIN,
    OrganizationMembership.Role.MSP_ADMIN,
}

WRITE_ROLES = {
    OrganizationMembership.Role.ORG_ADMIN,
    OrganizationMembership.Role.MSP_ADMIN,
    OrganizationMembership.Role.MSP_TECH,
    OrganizationMembership.Role.AUDITOR,
}


def get_accessible_organizations(user):
    """
    Strictly resolves every Organization a user is allowed to access:
    1. Direct active memberships (their own org or MSP org).
    2. If MSP_ADMIN in an MSP org -> all customer organizations under that MSP.
    3. If MSP_TECH in an MSP org -> ONLY customer organizations explicitly assigned via MspTechnicianAssignment.
    """
    if not user or not user.is_authenticated:
        return Organization.objects.none()

    if user.is_superuser:
        return Organization.objects.filter(is_active=True)

    memberships = OrganizationMembership.objects.filter(user=user, is_active=True).select_related("organization")
    direct_org_ids = set()
    msp_admin_org_ids = set()
    msp_tech_org_ids = set()

    for m in memberships:
        direct_org_ids.add(m.organization_id)
        if m.organization.org_type == Organization.OrgType.MSP:
            if m.role == OrganizationMembership.Role.MSP_ADMIN:
                msp_admin_org_ids.add(m.organization_id)
            elif m.role == OrganizationMembership.Role.MSP_TECH:
                msp_tech_org_ids.add(m.organization_id)

    assigned_customer_ids = set()
    if msp_tech_org_ids:
        assigned_customer_ids = set(
            MspTechnicianAssignment.objects.filter(
                msp_organization_id__in=msp_tech_org_ids,
                technician=user,
            ).values_list("customer_organization_id", flat=True)
        )

    return Organization.objects.filter(is_active=True).filter(
        Q(id__in=direct_org_ids)
        | Q(parent_msp_id__in=msp_admin_org_ids)
        | Q(id__in=assigned_customer_ids)
    ).distinct()


def get_user_role_for_org(user, organization):
    if not user or not user.is_authenticated or not organization:
        return None
    if user.is_superuser:
        return OrganizationMembership.Role.ORG_ADMIN

    direct = OrganizationMembership.objects.filter(
        user=user, organization=organization, is_active=True
    ).first()
    if direct:
        return direct.role

    if organization.parent_msp_id:
        msp_membership = OrganizationMembership.objects.filter(
            user=user, organization_id=organization.parent_msp_id, is_active=True
        ).first()
        if msp_membership:
            if msp_membership.role == OrganizationMembership.Role.MSP_ADMIN:
                return OrganizationMembership.Role.MSP_ADMIN
            if msp_membership.role == OrganizationMembership.Role.MSP_TECH:
                is_assigned = MspTechnicianAssignment.objects.filter(
                    msp_organization_id=organization.parent_msp_id,
                    technician=user,
                    customer_organization=organization,
                ).exists()
                if is_assigned:
                    return OrganizationMembership.Role.MSP_TECH
    return None


def get_active_organization(request):
    """Resolves the user's active tenant and ensures they still have backend permission to access it."""
    accessible = get_accessible_organizations(request.user)
    if not accessible.exists():
        return None

    org = request.user.active_organization
    if org and accessible.filter(pk=org.pk).exists():
        return org

    first_org = accessible.first()
    request.user.active_organization = first_org
    request.user.save(update_fields=["active_organization"])
    return first_org


def require_org_access(allowed_roles=None):
    """Decorator enforcing backend organization isolation and role checks."""
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            org = get_active_organization(request)
            if not org:
                raise PermissionDenied("No active organization access.")
            role = get_user_role_for_org(request.user, org)
            if not role:
                raise PermissionDenied("Access denied to this organization.")
            if allowed_roles and role not in allowed_roles:
                raise PermissionDenied("Your role does not permit this action.")
            request.active_org = org
            request.active_org_role = role
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


class IsOrganizationMember(BasePermission):
    """DRF Permission enforcing active organization access."""

    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        org = get_active_organization(request)
        if not org:
            return False
        request.active_org = org
        request.active_org_role = get_user_role_for_org(request.user, org)
        return request.active_org_role is not None

    def has_object_permission(self, request, view, obj):
        org_id = getattr(obj, "organization_id", None) or getattr(obj, "id", None)
        return get_accessible_organizations(request.user).filter(pk=org_id).exists()