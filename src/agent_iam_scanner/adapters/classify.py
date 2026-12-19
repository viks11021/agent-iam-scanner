"""Sort roles into privilege levels from the permissions they hold.

The order matters: a role that can change IAM policy is self_grant even if it
can also do everything else, because that is the worst thing it can do.
"""

from __future__ import annotations

from fnmatch import fnmatchcase

from ..model import Privilege

GCP_SELF_GRANT = (".setIamPolicy",)
GCP_IMPERSONATE = (
    "iam.serviceAccounts.actAs",
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.getOpenIdToken",
    "iam.serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccountKeys.create",
)
GCP_LOG_TAMPER = (
    "logging.sinks.update",
    "logging.sinks.delete",
    "logging.buckets.update",
    "logging.buckets.delete",
    "logging.settings.update",
    "logging.exclusions.create",
    "logging.exclusions.update",
    "resourcemanager.projects.updateAuditConfig",
)
GCP_ADMIN_HINT = 1000  # a custom role this big is admin in all but name


def classify_gcp(role_name: str, permissions: list[str]) -> Privilege:
    if role_name == "roles/owner":
        return Privilege.SELF_GRANT
    if role_name == "roles/editor":
        return Privilege.ADMIN
    perms = set(permissions)
    if any(p.endswith(GCP_SELF_GRANT) for p in perms):
        return Privilege.SELF_GRANT
    if perms & set(GCP_IMPERSONATE):
        return Privilege.IMPERSONATE
    if perms & set(GCP_LOG_TAMPER):
        return Privilege.LOG_TAMPER
    if len(perms) >= GCP_ADMIN_HINT:
        return Privilege.ADMIN
    if any(_gcp_is_write(p) for p in perms):
        return Privilege.WRITE
    return Privilege.READ


def _gcp_is_write(permission: str) -> bool:
    verb = permission.rsplit(".", 1)[-1]
    return not verb.startswith(("get", "list", "search", "query", "read", "view"))


AZURE_SELF_GRANT = (
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/elevateAccess/Action",
)
AZURE_IMPERSONATE = (
    "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
    "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
)
AZURE_LOG_TAMPER = (
    "Microsoft.Insights/diagnosticSettings/write",
    "Microsoft.Insights/diagnosticSettings/delete",
    "Microsoft.Insights/logProfiles/write",
    "Microsoft.Insights/logProfiles/delete",
    "Microsoft.OperationalInsights/workspaces/delete",
)


def _azure_grants(actions: list[str], not_actions: list[str], target: str) -> bool:
    if any(fnmatchcase(target.lower(), n.lower()) for n in not_actions):
        return False
    return any(fnmatchcase(target.lower(), a.lower()) for a in actions)


def classify_azure(permissions: list[dict]) -> Privilege:
    actions: list[str] = []
    not_actions: list[str] = []
    data_actions: list[str] = []
    for block in permissions:
        actions += block.get("actions", [])
        not_actions += block.get("notActions", [])
        data_actions += block.get("dataActions", [])

    def has(targets: tuple[str, ...]) -> bool:
        return any(_azure_grants(actions, not_actions, t) for t in targets)

    if has(AZURE_SELF_GRANT):
        return Privilege.SELF_GRANT
    if "*" in actions:
        return Privilege.ADMIN
    if has(AZURE_IMPERSONATE):
        return Privilege.IMPERSONATE
    if has(AZURE_LOG_TAMPER):
        return Privilege.LOG_TAMPER
    writes = [a for a in actions + data_actions if not a.lower().endswith("/read")]
    return Privilege.WRITE if writes else Privilege.READ
