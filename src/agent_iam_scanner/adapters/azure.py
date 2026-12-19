"""Live collector for Azure. Reads one subscription and returns a neutral graph.

What it reads, all with read-only calls:
  - Foundry (AI Services) accounts, their projects, and the agents in each
    project (Foundry data plane)
  - role assignments and role definitions on the subscription
  - which principals still exist, and their type (Microsoft Graph getByIds)
  - Entra agent identities and their sponsors (Graph beta)
  - client secrets and certificates on the service principals agents use
  - deny assignments, and Conditional Access policies that target service
    principals
  - diagnostic settings on each Foundry account

A section that fails (permission missing, API not available in the tenant)
is skipped with a warning so the rest of the scan still runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..model import (
    Agent,
    Grant,
    Graph,
    Guardrail,
    Identity,
    IdentityKind,
    LogConfig,
    Role,
)
from .classify import classify_azure
from .http import ApiError, Http, paged_next_link

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"
ARM_AUTHZ_VERSION = "2022-04-01"
COGNITIVE_VERSION = "2025-06-01"
DIAG_VERSION = "2021-05-01-preview"
FOUNDRY_VERSION = "v1"
AUTHZ = "providers/Microsoft.Authorization"

EVERYONE = "00000000-0000-0000-0000-000000000000"
SKIPPED_PRINCIPAL_TYPES = {"User", "Group"}

ENV_KEYS = ("env", "environment", "stage")
OWNER_KEYS = ("owner", "team")

# The Foundry agent object does not document a field for the agent's own
# Entra identity yet. These are the places checked, in order. If none is set,
# the agent is treated as running on its project's shared identity, which is
# how legacy Foundry agents work. Check this against a real response.
AGENT_IDENTITY_PATHS = (
    ("agent_identity", "principal_id"),
    ("agent_identity", "object_id"),
    ("agent_identity", "id"),
    ("identity", "principal_id"),
    ("identity", "principalId"),
    ("versions", "latest", "agent_identity", "principal_id"),
    ("versions", "latest", "agent_identity", "object_id"),
)


def token_scope(url: str) -> str:
    if url.startswith(ARM):
        return f"{ARM}/.default"
    if url.startswith(GRAPH):
        return f"{GRAPH}/.default"
    if ".services.ai.azure.com/" in url:
        return "https://ai.azure.com/.default"
    raise ValueError(f"no token scope for {url}")


def _dig(obj: dict, path: tuple[str, ...]) -> str | None:
    cur: object = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur if isinstance(cur, str) and cur else None


def _tag(tags: dict | None, keys: tuple[str, ...]) -> str | None:
    tags = {str(k).lower(): v for k, v in (tags or {}).items()}
    for k in keys:
        if tags.get(k):
            return str(tags[k]).lower() if k in ENV_KEYS else str(tags[k])
    return None


def _last(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1]


@dataclass
class AzureCollector:
    http: Http
    subscription_id: str
    warnings: list[str] = field(default_factory=list)

    def collect(self) -> Graph:
        sub = f"{ARM}/subscriptions/{self.subscription_id}"
        accounts = self._foundry_accounts(sub)
        agents, project_identities = self._agents(accounts)
        roles = self._roles(sub)
        grants = self._grants(sub)
        agent_identities = self._agent_identities()
        identities = self._identities(agents, grants, agent_identities, project_identities)
        return Graph(
            agents=agents,
            identities=identities,
            roles=roles,
            grants=grants,
            guardrails=self._deny_assignments(sub) + self._conditional_access(),
            log_configs=self._log_configs(accounts),
        )

    def _warn(self, what: str, exc: Exception) -> None:
        self.warnings.append(f"azure {self.subscription_id}: skipped {what}: {exc}")

    # -- Foundry -----------------------------------------------------------

    def _foundry_accounts(self, sub: str) -> list[dict]:
        url = (
            f"{sub}/providers/Microsoft.CognitiveServices/accounts?api-version={COGNITIVE_VERSION}"
        )
        try:
            return [a for a in paged_next_link(self.http, url) if a.get("kind") == "AIServices"]
        except ApiError as exc:
            self._warn("Foundry accounts", exc)
            return []

    def _agents(self, accounts: list[dict]) -> tuple[list[Agent], set[str]]:
        agents: list[Agent] = []
        project_identities: set[str] = set()
        for acc in accounts:
            url = f"{ARM}{acc['id']}/projects?api-version={COGNITIVE_VERSION}"
            try:
                projects = list(paged_next_link(self.http, url))
            except ApiError as exc:
                self._warn(f"projects of {acc.get('name')}", exc)
                continue
            host = (acc.get("properties") or {}).get("customSubDomainName") or acc["name"]
            for proj in projects:
                short = _last(proj["name"])
                shared = (proj.get("identity") or {}).get("principalId")
                base = f"https://{host}.services.ai.azure.com/api/projects/{short}"
                for item in self._project_agents(base, acc["name"], short):
                    own = next((v for p in AGENT_IDENTITY_PATHS if (v := _dig(item, p))), None)
                    identity = own or shared
                    if not identity:
                        continue
                    if not own:
                        project_identities.add(identity)
                    meta = item.get("metadata") or _dig_dict(
                        item, ("versions", "latest", "metadata")
                    )
                    name = item.get("name") or item.get("id", "")
                    agents.append(
                        Agent(
                            id=f"{proj['id']}/agents/{name}",
                            cloud="azure",
                            scope=self.subscription_id,
                            name=name,
                            identity_id=identity,
                            env=_tag(meta, ENV_KEYS) or _tag(proj.get("tags"), ENV_KEYS),
                            owner=_tag(meta, OWNER_KEYS) or _tag(proj.get("tags"), OWNER_KEYS),
                            created=_created(item),
                            source_ref=f"foundry:{acc['name']}/{short}/agents/{name}",
                        )
                    )
        return agents, project_identities

    def _project_agents(self, base: str, account: str, project: str) -> list[dict]:
        found: dict[str, dict] = {}
        for path in ("agents", "assistants"):  # current API, then the classic one
            try:
                doc = self.http.get(f"{base}/{path}?api-version={FOUNDRY_VERSION}")
            except ApiError as exc:
                if exc.status != 404:
                    self._warn(f"{path} in {account}/{project}", exc)
                continue
            for item in doc.get("data", doc.get("value", [])):
                found.setdefault(item.get("name") or item.get("id", ""), item)
        return list(found.values())

    # -- RBAC --------------------------------------------------------------

    def _roles(self, sub: str) -> list[Role]:
        url = f"{sub}/{AUTHZ}/roleDefinitions?api-version={ARM_AUTHZ_VERSION}"
        try:
            defs = list(paged_next_link(self.http, url))
        except ApiError as exc:
            self._warn("role definitions", exc)
            return []
        roles = []
        for d in defs:
            props = d.get("properties") or {}
            perms = props.get("permissions", [])
            roles.append(
                Role(
                    id=d["name"],
                    cloud="azure",
                    name=props.get("roleName", ""),
                    privilege=classify_azure(perms),
                    permission_count=sum(
                        len(p.get("actions", [])) + len(p.get("dataActions", [])) for p in perms
                    ),
                )
            )
        return roles

    def _grants(self, sub: str) -> list[Grant]:
        url = f"{sub}/{AUTHZ}/roleAssignments?api-version={ARM_AUTHZ_VERSION}"
        try:
            items = list(paged_next_link(self.http, url))
        except ApiError as exc:
            self._warn("role assignments", exc)
            return []
        grants = []
        for ra in items:
            p = ra.get("properties") or {}
            if p.get("principalType") in SKIPPED_PRINCIPAL_TYPES:
                continue
            grants.append(
                Grant(
                    id=ra["id"],
                    cloud="azure",
                    identity_id=p["principalId"],
                    role_id=_last(p["roleDefinitionId"]),
                    scope=p.get("scope", ""),
                    condition=p.get("condition"),
                    source_ref=f"arm:{ra['id']}",
                )
            )
        return grants

    # -- identities --------------------------------------------------------

    def _agent_identities(self) -> dict[str, dict]:
        base = f"{GRAPH}/beta/servicePrincipals/microsoft.graph.agentIdentity"
        attempts = (
            f"{base}?$select=id,displayName,agentIdentityBlueprintId&$expand=sponsors($select=id)",
            f"{base}?$select=id,displayName,agentIdentityBlueprintId",
        )
        last: ApiError | None = None
        for url in attempts:
            try:
                return {i["id"]: i for i in paged_next_link(self.http, url)}
            except ApiError as exc:
                last = exc
        if last:
            self._warn("Entra agent identities", last)
        return {}

    def _lookup(self, ids: list[str]) -> dict[str, dict] | None:
        """Returns the principals that exist, or None if the lookup failed."""
        found: dict[str, dict] = {}
        for start in range(0, len(ids), 1000):
            body = {
                "ids": ids[start : start + 1000],
                "types": ["servicePrincipal", "user", "group"],
            }
            try:
                doc = self.http.post(f"{GRAPH}/v1.0/directoryObjects/getByIds", body)
            except ApiError as exc:
                self._warn("principal lookup (existence unknown)", exc)
                return None
            found.update({o["id"]: o for o in doc.get("value", [])})
        return found

    def _has_secrets(self, sp: dict) -> bool:
        if sp.get("passwordCredentials") or sp.get("keyCredentials"):
            return True
        if sp.get("servicePrincipalType") != "Application" or not sp.get("appId"):
            return False
        url = (
            f"{GRAPH}/v1.0/applications(appId='{sp['appId']}')"
            "?$select=passwordCredentials,keyCredentials"
        )
        try:
            app = self.http.get(url)
        except ApiError as exc:
            if exc.status != 404:  # 404: app lives in another tenant
                self._warn(f"credentials of app {sp['appId']}", exc)
            return False
        return bool(app.get("passwordCredentials") or app.get("keyCredentials"))

    def _identities(
        self,
        agents: list[Agent],
        grants: list[Grant],
        agent_identities: dict[str, dict],
        project_identities: set[str],
    ) -> list[Identity]:
        used = {a.identity_id for a in agents}
        ids = sorted(used | {g.identity_id for g in grants} | set(agent_identities))
        looked_up = self._lookup(ids) if ids else {}
        lookup_failed = looked_up is None
        found = looked_up or {}
        out: list[Identity] = []
        for pid in ids:
            sp = found.get(pid)
            ai = agent_identities.get(pid)
            if sp is None and ai is None:
                out.append(
                    Identity(
                        id=pid,
                        cloud="azure",
                        kind=IdentityKind.UNKNOWN,
                        exists=lookup_failed,  # do not call it deleted if we could not check
                    )
                )
                continue
            obj = sp or ai or {}
            out.append(
                Identity(
                    id=pid,
                    cloud="azure",
                    kind=_kind(obj, ai is not None, pid in project_identities),
                    display_name=obj.get("displayName", ""),
                    key_auth=pid in used and sp is not None and self._has_secrets(sp),
                    owner=_sponsor(ai),
                    source_ref=f"graph:servicePrincipals/{pid}",
                )
            )
        return out

    # -- guardrails --------------------------------------------------------

    def _deny_assignments(self, sub: str) -> list[Guardrail]:
        url = f"{sub}/{AUTHZ}/denyAssignments?api-version={ARM_AUTHZ_VERSION}"
        try:
            items = list(paged_next_link(self.http, url))
        except ApiError as exc:
            self._warn("deny assignments", exc)
            return []
        out = []
        for d in items:
            p = d.get("properties") or {}
            covers = sorted(
                {
                    "*" if pr.get("id") == EVERYONE else pr.get("id", "")
                    for pr in p.get("principals", [])
                }
            )
            out.append(
                Guardrail(
                    id=d["id"],
                    cloud="azure",
                    kind="deny_assignment",
                    scope=p.get("scope", ""),
                    covers=covers,
                    source_ref=f"arm:{d['id']}",
                )
            )
        return out

    def _conditional_access(self) -> list[Guardrail]:
        url = f"{GRAPH}/v1.0/identity/conditionalAccess/policies"
        try:
            items = list(paged_next_link(self.http, url))
        except ApiError as exc:
            self._warn("Conditional Access policies", exc)
            return []
        out = []
        for pol in items:
            if pol.get("state") != "enabled":
                continue
            apps = (pol.get("conditions") or {}).get("clientApplications") or {}
            include = apps.get("includeServicePrincipals") or []
            if not include:
                continue
            covers = sorted({"*" if i == "ServicePrincipalsInMyTenant" else i for i in include})
            out.append(
                Guardrail(
                    id=pol["id"],
                    cloud="azure",
                    kind="conditional_access",
                    scope="tenant",
                    covers=covers,
                    source_ref=f"graph:conditionalAccess/policies/{pol['id']}",
                )
            )
        return out

    # -- logs --------------------------------------------------------------

    def _log_configs(self, accounts: list[dict]) -> list[LogConfig]:
        out = []
        for acc in accounts:
            url = (
                f"{ARM}{acc['id']}/providers/Microsoft.Insights/diagnosticSettings"
                f"?api-version={DIAG_VERSION}"
            )
            try:
                settings = list(paged_next_link(self.http, url))
            except ApiError as exc:
                self._warn(f"diagnostic settings of {acc.get('name')}", exc)
                continue
            read = write = False
            for s in settings:
                for log in (s.get("properties") or {}).get("logs", []):
                    if not log.get("enabled"):
                        continue
                    group = (log.get("categoryGroup") or "").lower()
                    cat = (log.get("category") or "").lower()
                    if group == "alllogs" or cat == "requestresponse":
                        read = True
                    if group in ("alllogs", "audit") or cat == "audit":
                        write = True
            out.append(
                LogConfig(
                    cloud="azure",
                    scope=acc["id"],
                    service="Microsoft.CognitiveServices",
                    read_logged=read,
                    write_logged=write,
                    source_ref=f"arm:{acc['id']}/diagnosticSettings",
                )
            )
        return out


def _dig_dict(obj: dict, path: tuple[str, ...]) -> dict | None:
    cur: object = obj
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur if isinstance(cur, dict) else None


def _created(item: dict) -> str | None:
    value = item.get("created_at") or item.get("createdAt")
    if isinstance(value, int):
        from datetime import datetime, timezone

        return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")
    return value if isinstance(value, str) else None


def _kind(obj: dict, is_agent_identity: bool, is_project_identity: bool) -> IdentityKind:
    if is_agent_identity or obj.get("@odata.type") == "#microsoft.graph.agentIdentity":
        return IdentityKind.AGENT_NATIVE
    if is_project_identity:
        return IdentityKind.DEFAULT  # a Foundry project identity shared by legacy agents
    sp_type = obj.get("servicePrincipalType")
    if sp_type == "ManagedIdentity":
        explicit = any("isexplicit=true" in n.lower() for n in obj.get("alternativeNames", []))
        return IdentityKind.CUSTOM if explicit else IdentityKind.MANAGED
    if sp_type == "Application" or obj.get("@odata.type") == "#microsoft.graph.servicePrincipal":
        return IdentityKind.SERVICE_PRINCIPAL
    return IdentityKind.UNKNOWN


def _sponsor(ai: dict | None) -> str | None:
    if not ai:
        return None
    sponsors = ai.get("sponsors") or []
    return sponsors[0].get("id") if sponsors else None
