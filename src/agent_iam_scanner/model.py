"""Cloud-neutral types.

Adapters turn GCP and Azure records into these types. Rules only ever see
these types, so a new cloud needs a new adapter and no new rules.
"""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Cloud = Literal["gcp", "azure"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IdentityKind(str, Enum):
    DEFAULT = "default"  # e.g. Compute Engine default SA, a shared service agent
    CUSTOM = "custom"  # a service account or user-assigned managed identity someone created
    AGENT_NATIVE = "agent_native"  # GCP agent identity, Entra agent identity
    MANAGED = "managed"  # system-assigned managed identity
    SERVICE_PRINCIPAL = "service_principal"
    UNKNOWN = "unknown"  # a principal we could not resolve (often deleted)


class Privilege(str, Enum):
    ADMIN = "admin"
    SELF_GRANT = "self_grant"  # can change IAM policy or role assignments
    IMPERSONATE = "impersonate"  # can act as another identity
    LOG_TAMPER = "log_tamper"  # can change log sinks, alerts, diagnostic settings
    WRITE = "write"
    READ = "read"


class Agent(_Strict):
    id: str
    cloud: Cloud
    scope: str = Field(description="Project or subscription the agent lives in")
    name: str
    identity_id: str = Field(description="Identity the agent runs as")
    env: str | None = Field(default=None, description="prod, test, demo... from labels or tags")
    created: str | None = Field(default=None, description="ISO 8601 creation time")
    owner: str | None = Field(default=None, description="Owner or team from labels or tags")
    source_ref: str = Field(default="", description="Pointer to the raw API record")


class Identity(_Strict):
    id: str
    cloud: Cloud
    kind: IdentityKind
    exists: bool = True
    display_name: str = ""
    key_auth: bool = Field(default=False, description="User-managed keys or local auth enabled")
    owner: str | None = None
    source_ref: str = ""


class Role(_Strict):
    id: str
    cloud: Cloud
    name: str = ""
    privilege: Privilege = Privilege.READ
    permission_count: int | None = None


class Grant(_Strict):
    id: str
    cloud: Cloud
    identity_id: str
    role_id: str
    scope: str
    inherited_from: str | None = None
    condition: str | None = None
    source_ref: str = ""


class Guardrail(_Strict):
    id: str
    cloud: Cloud
    kind: Literal["deny_policy", "access_boundary", "conditional_access", "deny_assignment"]
    scope: str
    covers: list[str] = Field(
        default_factory=list,
        description="Identity ids or principal-set patterns this guardrail applies to",
    )
    source_ref: str = ""


class LogConfig(_Strict):
    cloud: Cloud
    scope: str
    service: str
    read_logged: bool
    write_logged: bool
    source_ref: str = ""


class Usage(_Strict):
    identity_id: str
    role_id: str
    permissions_total: int
    permissions_used: int
    window_days: int = 90
    source_ref: str = ""


class Graph(_Strict):
    """Everything one scan collected, in neutral form."""

    schema_version: Literal["1"] = "1"
    agents: list[Agent] = Field(default_factory=list)
    identities: list[Identity] = Field(default_factory=list)
    roles: list[Role] = Field(default_factory=list)
    grants: list[Grant] = Field(default_factory=list)
    guardrails: list[Guardrail] = Field(default_factory=list)
    log_configs: list[LogConfig] = Field(default_factory=list)
    usage: list[Usage] = Field(default_factory=list)

    def to_opa_input(self) -> dict:
        return self.model_dump(mode="json")

    @classmethod
    def merge(cls, graphs: list[Graph]) -> Graph:
        """Combine graphs from several projects, subscriptions or files.

        Identities and roles that appear in more than one graph are kept once.
        """
        out = cls()
        seen_identities: set[tuple[str, str]] = set()
        seen_roles: set[tuple[str, str]] = set()
        for g in graphs:
            out.agents += g.agents
            out.grants += g.grants
            out.guardrails += g.guardrails
            out.log_configs += g.log_configs
            out.usage += g.usage
            for i in g.identities:
                if (i.cloud, i.id) not in seen_identities:
                    seen_identities.add((i.cloud, i.id))
                    out.identities.append(i)
            for r in g.roles:
                if (r.cloud, r.id) not in seen_roles:
                    seen_roles.add((r.cloud, r.id))
                    out.roles.append(r)
        return out


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}[self.value]


class Finding(_Strict):
    fingerprint: str
    rule: str
    title: str
    severity: Severity
    cloud: Cloud
    identity_id: str
    agent_ids: list[str] = Field(default_factory=list)
    scope: str = ""
    role_id: str = ""
    message: str
    evidence: list[str] = Field(default_factory=list)
    rule_version: str

    @staticmethod
    def make_fingerprint(
        rule: str,
        cloud: str,
        identity_id: str,
        scope: str,
        role_id: str,
        agent_ids: list[str],
    ) -> str:
        """Stable id for a finding, so the same problem matches across runs."""
        key = json.dumps(
            [rule, cloud, identity_id, scope, role_id, sorted(agent_ids)], separators=(",", ":")
        )
        return hashlib.sha256(key.encode()).hexdigest()[:16]
