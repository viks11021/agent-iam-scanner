from urllib.parse import quote

from agent_iam_scanner.adapters.gcp import GcpCollector, guardrail_entry, normalise_identity
from agent_iam_scanner.engine import evaluate
from agent_iam_scanner.model import IdentityKind, Privilege

from .conftest import requires_opa
from .fakes import FakeHttp

P = "demo-ai-prj"
NUM = "111111111111"
AGENT_ID = (
    f"agents.global.org-1.system.id.goog/resources/aiplatform/projects/{NUM}"
    "/locations/europe-west1/reasoningEngines/1"
)
SA = f"agent-sa@{P}.iam.gserviceaccount.com"
DENY = (
    f"policies/{quote(f'cloudresourcemanager.googleapis.com/projects/{P}', safe='')}/denypolicies"
)
AE = f"https://europe-west1-aiplatform.googleapis.com/v1/projects/{P}/locations/europe-west1"


def routes():
    return {
        f"https://cloudresourcemanager.googleapis.com/v3/projects/{P}": {"name": f"projects/{NUM}"},
        f"{AE}/reasoningEngines": {
            "reasoningEngines": [
                {
                    "name": f"projects/{NUM}/locations/europe-west1/reasoningEngines/1",
                    "displayName": "support-bot",
                    "spec": {"identityType": "AGENT_IDENTITY", "effectiveIdentity": AGENT_ID},
                    "labels": {"env": "PROD", "owner": "team-support"},
                },
                {
                    "name": f"projects/{NUM}/locations/europe-west1/reasoningEngines/2",
                    "displayName": "docs-agent",
                    "spec": {"serviceAccount": SA},
                },
                {
                    "name": f"projects/{NUM}/locations/europe-west1/reasoningEngines/3",
                    "displayName": "old-bot",
                    "spec": {},
                },
            ]
        },
        f"https://cloudresourcemanager.googleapis.com/v1/projects/{P}:getIamPolicy": {
            "bindings": [
                {
                    "role": "roles/aiplatform.user",
                    "members": [
                        f"serviceAccount:{SA}",
                        "principal://" + AGENT_ID,
                        "user:bob@x.com",
                    ],
                },
                {
                    "role": "roles/editor",
                    "members": [f"deleted:serviceAccount:old@{P}.iam.gserviceaccount.com?uid=9"],
                },
                {
                    "role": "roles/resourcemanager.projectIamAdmin",
                    "members": [f"serviceAccount:{SA}"],
                },
            ],
            "auditConfigs": [
                {"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}
            ],
        },
        f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts": {
            "accounts": [{"email": SA, "displayName": "agent sa"}]
        },
        f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts/{SA}/keys": {
            "keys": [{"name": "k1", "keyType": "USER_MANAGED"}]
        },
        "https://iam.googleapis.com/v1/roles/aiplatform.user": {
            "title": "Vertex AI User",
            "includedPermissions": ["aiplatform.endpoints.predict", "aiplatform.endpoints.get"],
        },
        "https://iam.googleapis.com/v1/roles/resourcemanager.projectIamAdmin": {
            "title": "Project IAM Admin",
            "includedPermissions": [
                "resourcemanager.projects.getIamPolicy",
                "resourcemanager.projects.setIamPolicy",
            ],
        },
        f"https://iam.googleapis.com/v2/{DENY}": {"policies": [{"name": f"{DENY}/d1"}]},
        f"https://iam.googleapis.com/v2/{DENY}/d1": {
            "rules": [
                {
                    "denyRule": {
                        "deniedPrincipals": [
                            "principalSet://agents.global.org-1.system.id.goog/"
                            f"attribute.platformContainer/aiplatform/projects/{NUM}"
                        ]
                    }
                }
            ]
        },
        f"https://iam.googleapis.com/v3/projects/{P}/locations/global/policyBindings": 403,
        f"https://recommender.googleapis.com/v1/projects/{P}/locations/global"
        "/insightTypes/google.iam.policy.Insight/insights": {
            "insights": [
                {
                    "name": "i1",
                    "content": {
                        "member": f"serviceAccount:{SA}",
                        "role": "roles/aiplatform.user",
                        "exercisedPermissions": [{"permission": "aiplatform.endpoints.predict"}],
                        "inferredPermissions": [],
                        "currentTotalPermissionsCount": "50",
                    },
                    "observationPeriod": "7776000s",
                }
            ]
        },
    }


def collect():
    http = FakeHttp(routes())
    c = GcpCollector(http, P, ("europe-west1",))
    return c.collect(), c, http


def test_agents_and_their_identities():
    g, _, _ = collect()
    by_name = {a.name: a for a in g.agents}
    assert by_name["support-bot"].identity_id == "principal://" + AGENT_ID
    assert by_name["support-bot"].env == "prod"
    assert by_name["support-bot"].owner == "team-support"
    assert by_name["docs-agent"].identity_id == f"serviceAccount:{SA}"
    assert by_name["old-bot"].identity_id == (
        f"serviceAccount:service-{NUM}@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
    )


def test_identity_kinds_keys_and_deleted_members():
    g, _, _ = collect()
    ids = {i.id: i for i in g.identities}
    assert ids["principal://" + AGENT_ID].kind is IdentityKind.AGENT_NATIVE
    assert ids[f"serviceAccount:{SA}"].kind is IdentityKind.CUSTOM
    assert ids[f"serviceAccount:{SA}"].key_auth is True
    service_agent = f"serviceAccount:service-{NUM}@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
    assert ids[service_agent].kind is IdentityKind.DEFAULT
    deleted = next(i for i in g.identities if i.id.startswith("deleted:"))
    assert deleted.exists is False
    assert not any(i.id.startswith("user:") for i in g.identities)


def test_roles_guardrails_logs_and_usage():
    g, c, _ = collect()
    roles = {r.id: r for r in g.roles}
    assert roles["roles/resourcemanager.projectIamAdmin"].privilege is Privilege.SELF_GRANT
    assert roles["roles/editor"].privilege is Privilege.ADMIN
    assert g.guardrails[0].covers == ["principal://agents.global.org-1.system.id.goog/*"]
    assert g.log_configs[0].read_logged is False
    assert (g.usage[0].permissions_used, g.usage[0].permissions_total) == (1, 50)
    assert g.usage[0].window_days == 90
    assert any("principal access boundary" in w for w in c.warnings)


def test_only_read_calls_are_made():
    _, _, http = collect()
    assert {m for m, _ in http.calls} == {"GET", "POST"}
    assert all(u.endswith(":getIamPolicy") for m, u in http.calls if m == "POST")


def test_locations_without_agent_engine_are_skipped_quietly():
    http = FakeHttp(routes())
    c = GcpCollector(http, P, ("europe-west1", "mars-central1"))
    c.collect()
    assert not any("mars-central1" in w for w in c.warnings)


def test_normalise_identity():
    assert (
        normalise_identity("a@p.iam.gserviceaccount.com")
        == "serviceAccount:a@p.iam.gserviceaccount.com"
    )
    assert (
        normalise_identity(
            "principal://iam.googleapis.com/projects/-/serviceAccounts/a@p.iam.gserviceaccount.com"
        )
        == "serviceAccount:a@p.iam.gserviceaccount.com"
    )
    assert normalise_identity(AGENT_ID) == "principal://" + AGENT_ID
    assert guardrail_entry("principalSet://goog/public:all") == "*"


@requires_opa
def test_collected_graph_runs_through_the_rules():
    g, _, _ = collect()
    rules = {f.rule for f in evaluate(g)}
    assert {"AIS-002", "AIS-003", "AIS-006", "AIS-008", "AIS-011"} <= rules
