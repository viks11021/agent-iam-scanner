"""Live collector for GCP. Reads one project and returns a neutral graph.

What it reads, all with read-only calls:
  - Agent Engine instances (reasoningEngines) in each location, and the
    identity each runs as (spec.effectiveIdentity, spec.serviceAccount, or the
    Agent Engine service agent when neither is set)
  - the project IAM policy (bindings and audit log config)
  - service accounts and their user-managed keys
  - the roles used in bindings, sorted into privilege levels
  - IAM deny policies on the project (and the organization, if given)
  - principal access boundary bindings on the project
  - IAM Recommender permission usage insights

A section that fails (API off, permission missing) is skipped with a warning
so the rest of the scan still runs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote

from ..model import (
    Agent,
    Grant,
    Graph,
    Guardrail,
    Identity,
    IdentityKind,
    LogConfig,
    Privilege,
    Role,
    Usage,
)
from .classify import classify_gcp
from .http import ApiError, Http, paged

DEFAULT_LOCATIONS = (
    "europe-west1",
    "europe-west2",
    "europe-west4",
    "us-central1",
    "us-east4",
    "us-west1",
    "asia-northeast1",
    "asia-southeast1",
    "australia-southeast1",
)

CRM = "https://cloudresourcemanager.googleapis.com"
IAM = "https://iam.googleapis.com"
RECOMMENDER = "https://recommender.googleapis.com"
AI_SERVICE = "aiplatform.googleapis.com"

ENV_LABELS = ("env", "environment", "stage")
OWNER_LABELS = ("owner", "team", "owning-team")

_DEFAULT_SA = (
    re.compile(r"^\d+-compute@developer\.gserviceaccount\.com$"),
    re.compile(r"^[^@]+@appspot\.gserviceaccount\.com$"),
    re.compile(r"^service-\d+@gcp-sa-[a-z0-9-]+\.iam\.gserviceaccount\.com$"),
    re.compile(r"^\d+@cloudservices\.gserviceaccount\.com$"),
)


def is_default_sa(email: str) -> bool:
    return any(p.match(email) for p in _DEFAULT_SA)


def agent_engine_service_agent(project_number: str) -> str:
    return f"serviceAccount:service-{project_number}@gcp-sa-aiplatform-re.iam.gserviceaccount.com"


def normalise_identity(value: str) -> str:
    """Turn an effectiveIdentity, serviceAccount or deny-policy principal into an IAM member."""
    v = value.strip()
    prefix = "principal://iam.googleapis.com/projects/-/serviceAccounts/"
    if v.startswith(prefix):
        return "serviceAccount:" + v[len(prefix) :]
    if v.startswith(("serviceAccount:", "principal://", "deleted:")):
        return v
    if "system.id.goog/" in v:
        return "principal://" + v
    if "@" in v:
        return "serviceAccount:" + v
    return v


def guardrail_entry(principal: str) -> str:
    """Map a deny-policy principal or principal set to a guardrail `covers` entry."""
    if principal == "principalSet://goog/public:all":
        return "*"
    if principal.startswith("principalSet://") and "system.id.goog" in principal:
        # Covers agent identities under that trust domain. Attribute filters
        # after the domain are not modelled, so this can over-count coverage.
        domain = principal[len("principalSet://") :].split("/", 1)[0]
        return f"principal://{domain}/*"
    return normalise_identity(principal)


def _label(labels: dict, keys: tuple[str, ...]) -> str | None:
    for k in keys:
        if labels.get(k):
            return str(labels[k]).lower() if k in ENV_LABELS else str(labels[k])
    return None


def _days(period: str | None, default: int = 90) -> int:
    if period and period.endswith("s"):
        try:
            return max(1, round(int(float(period[:-1])) / 86400))
        except ValueError:
            pass
    return default


@dataclass
class GcpCollector:
    http: Http
    project_id: str
    locations: tuple[str, ...] = DEFAULT_LOCATIONS
    org_id: str | None = None
    warnings: list[str] = field(default_factory=list)

    def collect(self) -> Graph:
        self.project_number = self._project_number()
        agents = self._agents()
        policy = self._iam_policy()
        sas = self._service_accounts()
        grants = self._grants(policy)
        identities = self._identities(agents, grants, sas)
        roles = self._roles({g.role_id for g in grants})
        return Graph(
            agents=agents,
            identities=identities,
            roles=roles,
            grants=grants,
            guardrails=self._deny_policies() + self._access_boundaries(),
            log_configs=self._log_configs(policy),
            usage=self._usage({i.id for i in identities}),
        )

    # -- helpers -----------------------------------------------------------

    def _warn(self, what: str, exc: Exception) -> None:
        self.warnings.append(f"gcp {self.project_id}: skipped {what}: {exc}")

    def _project_number(self) -> str:
        try:
            doc = self.http.get(f"{CRM}/v3/projects/{self.project_id}")
            return doc["name"].split("/", 1)[1]
        except (ApiError, KeyError, IndexError) as exc:
            self._warn("project lookup (project number unknown)", exc)
            return ""

    # -- agents ------------------------------------------------------------

    def _agents(self) -> list[Agent]:
        agents: list[Agent] = []
        for loc in self.locations:
            url = (
                f"https://{loc}-aiplatform.googleapis.com/v1/projects/{self.project_id}"
                f"/locations/{loc}/reasoningEngines"
            )
            try:
                engines = list(paged(self.http, url, "reasoningEngines"))
            except ApiError as exc:
                if exc.status in (400, 404):
                    continue  # Agent Engine not offered in this location
                self._warn(f"Agent Engine in {loc}", exc)
                continue
            for e in engines:
                agents.append(self._agent(e))
        return agents

    def _agent(self, e: dict) -> Agent:
        spec = e.get("spec") or {}
        labels = e.get("labels") or {}
        if spec.get("effectiveIdentity"):
            identity = normalise_identity(spec["effectiveIdentity"])
        elif spec.get("serviceAccount"):
            identity = normalise_identity(spec["serviceAccount"])
        else:
            identity = agent_engine_service_agent(self.project_number)
        return Agent(
            id=e["name"],
            cloud="gcp",
            scope=self.project_id,
            name=e.get("displayName") or e["name"].rsplit("/", 1)[-1],
            identity_id=identity,
            env=_label(labels, ENV_LABELS),
            owner=_label(labels, OWNER_LABELS),
            created=e.get("createTime"),
            source_ref=f"aiplatform:{e['name']}",
        )

    # -- IAM policy --------------------------------------------------------

    def _iam_policy(self) -> dict:
        url = f"{CRM}/v1/projects/{self.project_id}:getIamPolicy"
        try:
            return self.http.post(url, {"options": {"requestedPolicyVersion": 3}})
        except ApiError as exc:
            self._warn("project IAM policy", exc)
            return {}

    def _grants(self, policy: dict) -> list[Grant]:
        grants: list[Grant] = []
        for b_index, b in enumerate(policy.get("bindings", [])):
            condition = (b.get("condition") or {}).get("expression")
            for member in b.get("members", []):
                if not member.startswith(("serviceAccount:", "deleted:", "principal://")):
                    continue  # people and groups are out of scope
                grants.append(
                    Grant(
                        id=f"gcp:{self.project_id}:{b_index}:{member}",
                        cloud="gcp",
                        identity_id=member,
                        role_id=b["role"],
                        scope=f"projects/{self.project_id}",
                        condition=condition,
                        source_ref=f"iam-policy:projects/{self.project_id}",
                    )
                )
        return grants

    def _service_accounts(self) -> dict[str, dict]:
        url = f"{IAM}/v1/projects/{self.project_id}/serviceAccounts"
        try:
            return {sa["email"]: sa for sa in paged(self.http, url, "accounts")}
        except ApiError as exc:
            self._warn("service accounts", exc)
            return {}

    def _has_user_keys(self, email: str) -> bool:
        url = f"{IAM}/v1/projects/{self.project_id}/serviceAccounts/{email}/keys"
        try:
            doc = self.http.get(url, {"keyTypes": "USER_MANAGED"})
        except ApiError as exc:
            self._warn(f"keys for {email}", exc)
            return False
        return any(not k.get("disabled") for k in doc.get("keys", []))

    def _identities(
        self, agents: list[Agent], grants: list[Grant], sas: dict[str, dict]
    ) -> list[Identity]:
        agent_ids = {a.identity_id for a in agents}
        ids = sorted(agent_ids | {g.identity_id for g in grants})
        out: list[Identity] = []
        for member in ids:
            if member.startswith("deleted:"):
                name = member.split(":", 2)[-1].split("?", 1)[0]
                out.append(
                    Identity(
                        id=member,
                        cloud="gcp",
                        kind=IdentityKind.UNKNOWN,
                        exists=False,
                        display_name=f"{name} (deleted)",
                    )
                )
            elif member.startswith("principal://") and "system.id.goog/" in member:
                out.append(
                    Identity(
                        id=member,
                        cloud="gcp",
                        kind=IdentityKind.AGENT_NATIVE,
                        display_name="agent identity " + member.rsplit("/", 1)[-1],
                        source_ref=member,
                    )
                )
            elif member.startswith("serviceAccount:"):
                email = member.split(":", 1)[1]
                sa = sas.get(email)
                kind = IdentityKind.DEFAULT if is_default_sa(email) else IdentityKind.CUSTOM
                out.append(
                    Identity(
                        id=member,
                        cloud="gcp",
                        kind=kind,
                        display_name=(sa or {}).get("displayName") or email.split("@", 1)[0],
                        key_auth=(
                            member in agent_ids
                            and sa is not None
                            and kind is IdentityKind.CUSTOM
                            and self._has_user_keys(email)
                        ),
                        source_ref=f"iam:projects/{self.project_id}/serviceAccounts/{email}"
                        if sa
                        else "",
                    )
                )
            else:
                out.append(Identity(id=member, cloud="gcp", kind=IdentityKind.UNKNOWN))
        return out

    # -- roles -------------------------------------------------------------

    def _roles(self, role_ids: set[str]) -> list[Role]:
        roles: list[Role] = []
        for rid in sorted(role_ids):
            if rid in ("roles/owner", "roles/editor"):
                roles.append(
                    Role(
                        id=rid,
                        cloud="gcp",
                        name=rid.split("/")[-1].title(),
                        privilege=classify_gcp(rid, []),
                    )
                )
                continue
            try:
                doc = self.http.get(f"{IAM}/v1/{rid}")
            except ApiError as exc:
                self._warn(f"role {rid}", exc)
                roles.append(Role(id=rid, cloud="gcp", privilege=Privilege.READ))
                continue
            perms = doc.get("includedPermissions", [])
            roles.append(
                Role(
                    id=rid,
                    cloud="gcp",
                    name=doc.get("title", ""),
                    privilege=classify_gcp(rid, perms),
                    permission_count=len(perms),
                )
            )
        return roles

    # -- guardrails --------------------------------------------------------

    def _deny_policies(self) -> list[Guardrail]:
        points = [f"projects/{self.project_id}"]
        if self.org_id:
            points.append(f"organizations/{self.org_id}")
        out: list[Guardrail] = []
        for point in points:
            attachment = quote(f"cloudresourcemanager.googleapis.com/{point}", safe="")
            url = f"{IAM}/v2/policies/{attachment}/denypolicies"
            try:
                names = [p["name"] for p in paged(self.http, url, "policies")]
                for name in names:
                    policy = self.http.get(f"{IAM}/v2/{name}")
                    covers: set[str] = set()
                    for rule in policy.get("rules", []):
                        for principal in (rule.get("denyRule") or {}).get("deniedPrincipals", []):
                            covers.add(guardrail_entry(principal))
                    out.append(
                        Guardrail(
                            id=name,
                            cloud="gcp",
                            kind="deny_policy",
                            scope=point,
                            covers=sorted(covers),
                            source_ref=f"iam-v2:{name}",
                        )
                    )
            except ApiError as exc:
                self._warn(f"deny policies on {point}", exc)
        return out

    def _access_boundaries(self) -> list[Guardrail]:
        url = f"{IAM}/v3/projects/{self.project_id}/locations/global/policyBindings"
        try:
            bindings = list(paged(self.http, url, "policyBindings"))
        except ApiError as exc:
            self._warn("principal access boundary bindings", exc)
            return []
        out: list[Guardrail] = []
        for b in bindings:
            if b.get("policyKind") != "PRINCIPAL_ACCESS_BOUNDARY":
                continue
            # A boundary bound to the project's principal set applies to the
            # principals in it. Modelled as covering every principal.
            out.append(
                Guardrail(
                    id=b["name"],
                    cloud="gcp",
                    kind="access_boundary",
                    scope=f"projects/{self.project_id}",
                    covers=["*"],
                    source_ref=f"iam-v3:{b['name']}",
                )
            )
        return out

    # -- logs and usage ----------------------------------------------------

    def _log_configs(self, policy: dict) -> list[LogConfig]:
        if not policy:
            return []
        types: set[str] = set()
        for cfg in policy.get("auditConfigs", []):
            if cfg.get("service") in (AI_SERVICE, "allServices"):
                types |= {c.get("logType") for c in cfg.get("auditLogConfigs", [])}
        return [
            LogConfig(
                cloud="gcp",
                scope=self.project_id,
                service=AI_SERVICE,
                read_logged="DATA_READ" in types,
                write_logged="DATA_WRITE" in types,
                source_ref=f"iam-policy:projects/{self.project_id}#auditConfigs",
            )
        ]

    def _usage(self, identity_ids: set[str]) -> list[Usage]:
        url = (
            f"{RECOMMENDER}/v1/projects/{self.project_id}/locations/global"
            "/insightTypes/google.iam.policy.Insight/insights"
        )
        try:
            insights = list(paged(self.http, url, "insights"))
        except ApiError as exc:
            self._warn("IAM Recommender permission usage", exc)
            return []
        out: list[Usage] = []
        for ins in insights:
            c = ins.get("content") or {}
            member = c.get("member", "")
            if member not in identity_ids or "currentTotalPermissionsCount" not in c:
                continue
            used = len(c.get("exercisedPermissions", [])) + len(c.get("inferredPermissions", []))
            out.append(
                Usage(
                    identity_id=member,
                    role_id=c.get("role", ""),
                    permissions_total=int(c["currentTotalPermissionsCount"]),
                    permissions_used=used,
                    window_days=_days(ins.get("observationPeriod")),
                    source_ref=f"recommender:{ins.get('name', '')}",
                )
            )
        return out
