from .permissions import get_accessible_organizations, get_active_organization, get_user_role_for_org


def tenant_context(request):
    if not getattr(request, "user", None) or not request.user.is_authenticated:
        return {
            "active_org": None,
            "active_org_role": None,
            "accessible_orgs": [],
        }

    active_org = get_active_organization(request)
    return {
        "active_org": active_org,
        "active_org_role": get_user_role_for_org(request.user, active_org) if active_org else None,
        "accessible_orgs": get_accessible_organizations(request.user),
    }