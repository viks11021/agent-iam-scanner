from agent_iam_scanner.adapters.azure import AzureCollector, token_scope
from agent_iam_scanner.engine import evaluate
from agent_iam_scanner.model import IdentityKind, Privilege

from .conftest import requires_opa
from .fakes import FakeHttp

SUB = "sub1"
ARM = "https://management.azure.com"
ACC = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acc"
CONTRIB = "b24988ac-6180-42a0-ab88-20f7382dd24c"
FOUNDRY = "https://acc-sub.services.ai.azure.com/api/projects/helpdesk"
AUTHZ = "providers/Microsoft.Authorization"
CONTRIB_ID = f"/subscriptions/{SUB}/{AUTHZ}/roleDefinitions/{CONTRIB}"
AGENT_IDS = "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity"


def routes(lookup=None):
    return {
        f"{ARM}/subscriptions/{SUB}/providers/Microsoft.CognitiveServices/accounts": {
            "value": [
                {
                    "id": ACC,
                    "name": "acc",
                    "kind": "AIServices",
                    "properties": {"customSubDomainName": "acc-sub"},
                },
                {"id": ACC + "2", "name": "acc2", "kind": "OpenAI"},
            ]
        },
        f"{ARM}{ACC}/projects": {
            "value": [
                {
                    "id": f"{ACC}/projects/helpdesk",
                    "name": "acc/helpdesk",
                    "identity": {"principalId": "proj-mi"},
                    "tags": {"Env": "prod"},
                }
            ]
        },
        f"{FOUNDRY}/agents": {
            "data": [
                {"name": "intake", "metadata": {"owner": "team-h"}},
                {"name": "router", "agent_identity": {"principal_id": "agent-id-1"}},
            ]
        },
        f"{FOUNDRY}/assistants": 404,
        f"{ARM}/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions": {
            "value": [
                {
                    "name": CONTRIB,
                    "properties": {
                        "roleName": "Contributor",
                        "permissions": [
                            {
                                "actions": ["*"],
                                "notActions": [
                                    "Microsoft.Authorization/*/Delete",
                                    "Microsoft.Authorization/*/Write",
                                    "Microsoft.Authorization/elevateAccess/Action",
                                ],
                            }
                        ],
                    },
                },
                {
                    "name": "reader",
                    "properties": {"roleName": "Reader", "permissions": [{"actions": ["*/read"]}]},
                },
            ]
        },
        f"{ARM}/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments": {
            "value": [
                {
                    "id": "ra1",
                    "properties": {
                        "principalId": "proj-mi",
                        "principalType": "ServicePrincipal",
                        "roleDefinitionId": CONTRIB_ID,
                        "scope": f"/subscriptions/{SUB}/resourceGroups/rg",
                    },
                },
                {
                    "id": "ra2",
                    "properties": {
                        "principalId": "gone-1",
                        "principalType": "ServicePrincipal",
                        "roleDefinitionId": "/x/roleDefinitions/reader",
                        "scope": f"/subscriptions/{SUB}",
                    },
                },
                {
                    "id": "ra3",
                    "properties": {
                        "principalId": "user-1",
                        "principalType": "User",
                        "roleDefinitionId": "/x/roleDefinitions/reader",
                        "scope": f"/subscriptions/{SUB}",
                    },
                },
            ]
        },
        AGENT_IDS: [
            400,  # first try asks for sponsors; pretend the tenant refuses that
            {
                "value": [
                    {"id": "agent-id-1", "displayName": "router agent"},
                    {"id": "agent-id-2", "displayName": "old agent"},
                ]
            },
        ],
        "https://graph.microsoft.com/v1.0/directoryObjects/getByIds": lookup
        or {
            "value": [
                {
                    "id": "proj-mi",
                    "displayName": "helpdesk project",
                    "servicePrincipalType": "ManagedIdentity",
                    "alternativeNames": ["isExplicit=False"],
                },
                {
                    "id": "agent-id-1",
                    "@odata.type": "#microsoft.graph.agentIdentity",
                    "displayName": "router agent",
                },
                {
                    "id": "agent-id-2",
                    "@odata.type": "#microsoft.graph.agentIdentity",
                    "displayName": "old agent",
                },
            ]
        },
        f"{ARM}/subscriptions/{SUB}/providers/Microsoft.Authorization/denyAssignments": {
            "value": []
        },
        "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies": {
            "value": [
                {
                    "id": "ca1",
                    "state": "enabled",
                    "conditions": {
                        "clientApplications": {
                            "includeServicePrincipals": ["ServicePrincipalsInMyTenant"]
                        }
                    },
                },
                {
                    "id": "ca2",
                    "state": "disabled",
                    "conditions": {"clientApplications": {"includeServicePrincipals": ["x"]}},
                },
            ]
        },
        f"{ARM}{ACC}/providers/Microsoft.Insights/diagnosticSettings": {
            "value": [{"properties": {"logs": [{"categoryGroup": "audit", "enabled": True}]}}]
        },
    }


def collect(lookup=None):
    http = FakeHttp(routes(lookup))
    c = AzureCollector(http, SUB)
    return c.collect(), c, http


def test_agents_use_own_identity_or_fall_back_to_project_identity():
    g, _, _ = collect()
    by_name = {a.name: a for a in g.agents}
    assert set(by_name) == {"intake", "router"}
    assert by_name["intake"].identity_id == "proj-mi"
    assert by_name["intake"].owner == "team-h"
    assert by_name["intake"].env == "prod"
    assert by_name["router"].identity_id == "agent-id-1"
    assert by_name["router"].id == f"{ACC}/projects/helpdesk/agents/router"


def test_identities():
    g, _, _ = collect()
    ids = {i.id: i for i in g.identities}
    assert ids["proj-mi"].kind is IdentityKind.DEFAULT
    assert ids["agent-id-1"].kind is IdentityKind.AGENT_NATIVE
    assert ids["agent-id-2"].kind is IdentityKind.AGENT_NATIVE
    assert ids["gone-1"].exists is False
    assert "user-1" not in ids


def test_failed_lookup_does_not_mark_principals_deleted():
    g, c, _ = collect(lookup=403)
    assert all(i.exists for i in g.identities)
    assert any("principal lookup" in w for w in c.warnings)


def test_roles_guardrails_and_logs():
    g, _, _ = collect()
    roles = {r.id: r for r in g.roles}
    assert roles[CONTRIB].privilege is Privilege.ADMIN
    assert roles["reader"].privilege is Privilege.READ
    assert [gr.covers for gr in g.guardrails] == [["*"]]
    assert g.log_configs[0].read_logged is False
    assert g.log_configs[0].write_logged is True


def test_only_read_calls_are_made():
    _, _, http = collect()
    assert all(m == "GET" or u.endswith("/getByIds") for m, u in http.calls)


def test_token_scopes():
    assert token_scope(f"{ARM}/subscriptions/x") == f"{ARM}/.default"
    assert token_scope(f"{FOUNDRY}/agents") == "https://ai.azure.com/.default"


@requires_opa
def test_collected_graph_runs_through_the_rules():
    g, _, _ = collect()
    rules = {f.rule for f in evaluate(g)}
    assert {"AIS-002", "AIS-003", "AIS-004", "AIS-006"} <= rules
