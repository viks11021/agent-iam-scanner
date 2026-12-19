import pytest

from agent_iam_scanner.adapters.classify import classify_azure, classify_gcp
from agent_iam_scanner.adapters.http import WriteBlocked, check_read_only
from agent_iam_scanner.model import Privilege


@pytest.mark.parametrize(
    "method,url",
    [
        ("GET", "https://iam.googleapis.com/v1/projects/p/serviceAccounts"),
        ("POST", "https://cloudresourcemanager.googleapis.com/v1/projects/p:getIamPolicy"),
        ("POST", "https://graph.microsoft.com/v1.0/directoryObjects/getByIds"),
    ],
)
def test_reads_are_allowed(method, url):
    check_read_only(method, url)


@pytest.mark.parametrize(
    "method,url",
    [
        ("POST", "https://cloudresourcemanager.googleapis.com/v1/projects/p:setIamPolicy"),
        ("PUT", "https://management.azure.com/subscriptions/s/providers/x"),
        ("DELETE", "https://iam.googleapis.com/v1/projects/p/serviceAccounts/sa"),
        ("PATCH", "https://graph.microsoft.com/v1.0/servicePrincipals/1"),
        ("POST", "https://graph.microsoft.com/v1.0/servicePrincipals"),
    ],
)
def test_writes_are_blocked(method, url):
    with pytest.raises(WriteBlocked):
        check_read_only(method, url)


@pytest.mark.parametrize(
    "role,perms,expected",
    [
        ("roles/owner", [], Privilege.SELF_GRANT),
        ("roles/editor", [], Privilege.ADMIN),
        ("roles/x", ["resourcemanager.projects.setIamPolicy"], Privilege.SELF_GRANT),
        ("roles/x", ["iam.serviceAccounts.getAccessToken"], Privilege.IMPERSONATE),
        ("roles/x", ["logging.sinks.update"], Privilege.LOG_TAMPER),
        ("roles/x", ["aiplatform.endpoints.predict"], Privilege.WRITE),
        ("roles/x", ["aiplatform.endpoints.get", "aiplatform.endpoints.list"], Privilege.READ),
    ],
)
def test_classify_gcp(role, perms, expected):
    assert classify_gcp(role, perms) == expected


CONTRIBUTOR = [
    {
        "actions": ["*"],
        "notActions": [
            "Microsoft.Authorization/*/Delete",
            "Microsoft.Authorization/*/Write",
            "Microsoft.Authorization/elevateAccess/Action",
        ],
    }
]


@pytest.mark.parametrize(
    "perms,expected",
    [
        ([{"actions": ["*"]}], Privilege.SELF_GRANT),  # Owner
        (CONTRIBUTOR, Privilege.ADMIN),
        ([{"actions": ["*/read", "Microsoft.Authorization/*"]}], Privilege.SELF_GRANT),
        ([{"actions": ["Microsoft.Insights/diagnosticSettings/*"]}], Privilege.LOG_TAMPER),
        ([{"actions": ["*/read"]}], Privilege.READ),
        ([{"actions": [], "dataActions": ["Microsoft.CognitiveServices/*"]}], Privilege.WRITE),
    ],
)
def test_classify_azure(perms, expected):
    assert classify_azure(perms) == expected
