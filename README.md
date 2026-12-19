# agent-iam-scanner

A read-only scanner for the identity side of AI agents on GCP and Azure.

It finds every agent, works out which identity it runs as, and flags the gaps that cloud security posture tools tend to miss: several agents sharing one identity, grants left behind for identities that no longer exist, broad roles on agent identities, no deny policy or access boundary above them, and missing audit logs for what they touch.

It never writes to your cloud. Fixes are meant to go out as Terraform pull requests that a person reviews.

## Status

v0.2 has all eleven v1 rules and live collection from GCP and Azure. The collectors are tested against recorded API shapes, not yet against a real project or tenant, so expect a few field names to need fixing on the first live run.

| Rule | What it flags | Default severity |
| --- | --- | --- |
| AIS-001 | Several agents share one identity | High |
| AIS-002 | An agent runs as a default identity (Compute Engine default SA, Agent Engine service agent, a Foundry project identity) | High |
| AIS-003 | Grants to deleted principals, or to an agent identity no agent uses | Medium (High for privileged roles) |
| AIS-004 | An agent identity holds a broad role (Owner, Editor, Contributor) or one that can change logging | High |
| AIS-005 | No deny policy, access boundary, deny assignment or Conditional Access policy covers an agent identity | Medium |
| AIS-006 | Data read logs are off for the AI service where agents run | Medium |
| AIS-007 | An agent identity used under 10% of a role's permissions over the usage window | Low |
| AIS-008 | An agent identity has user-managed keys or client secrets | High |
| AIS-009 | A test or demo agent holds grants on a scope where production agents run | Medium |
| AIS-010 | No owner label on the agent and no owner or sponsor on its identity | Low |
| AIS-011 | An agent identity can change IAM policy (critical) or impersonate other identities (high) | Critical |

## How it works

```
GCP / Azure APIs -> adapter -> neutral graph (JSON) -> Rego rules (OPA) -> findings -> table / JSON
```

Adapters map cloud records to seven neutral types: Agent, Identity, Grant, Role, Guardrail, LogConfig and Usage. Rules are written in Rego and only see those types, so the same rule works on both clouds.

Every live call goes through one HTTP client that only allows GET, plus the two read methods that use POST (`getIamPolicy` and Graph `getByIds`). Anything else raises before a request is sent.

## Try it

You need Python 3.10 or newer and the [OPA](https://www.openpolicyagent.org/) binary on your PATH (`brew install opa` on macOS).

```
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

agent-iam-scanner rules
agent-iam-scanner scan -i examples/broken_estate.json
agent-iam-scanner scan -i examples/broken_estate.json -f json -o findings.json
agent-iam-scanner scan -i examples/clean_estate.json --fail-on high
```

`examples/broken_estate.json` is a made-up estate where every rule fires. `examples/clean_estate.json` should give no findings.

## Scan a live project or subscription

Install the extra for the cloud you want and sign in the usual way.

```
pip install -e ".[gcp,azure]"

gcloud auth application-default login
agent-iam-scanner scan --gcp-project my-ai-project --gcp-location europe-west2

az login
agent-iam-scanner scan --azure-subscription 00000000-0000-0000-0000-000000000000
```

Both options repeat, and you can mix them with `-i`. To save what was collected and scan it later, use `collect`:

```
agent-iam-scanner collect --gcp-project my-ai-project -o graph.local.json
agent-iam-scanner scan -i graph.local.json
```

A section the scanner cannot read (an API that is off, a missing permission) is skipped with a warning on stderr, and the rest of the scan carries on. Treat a warning as a gap in the results.

### Permissions it needs

GCP, on the project:

- `roles/iam.securityReviewer` for the IAM policy, service accounts, keys and roles
- `roles/aiplatform.viewer` to list Agent Engine instances
- `roles/iam.denyReviewer` for deny policies (and on the organization if you pass `--gcp-org`)
- `roles/recommender.iamViewer` for permission usage
- `roles/browser` to look up the project number

Azure:

- Reader on the subscription for role assignments, deny assignments, Foundry accounts and diagnostic settings
- Foundry User (previously called Azure AI User) on each Foundry project, to list agents. I could not find a read-only Foundry data plane role, so this one can also write. The scanner itself only sends GET requests to Foundry.
- Microsoft Graph read access to service principals, applications, Conditional Access policies and agent identities (for example `Application.Read.All`, `Policy.Read.All`, and the agent identity read permission). Check the current Graph docs, because the agent identity APIs are still in preview.

### Known gaps

- GCP: only Agent Engine agents are found. Agents on Cloud Run or GKE are not discovered yet. Folder-level deny policies are not read. A principal access boundary binding on the project is treated as covering every principal.
- Azure: the Foundry agent object does not document a field for the agent's own Entra identity yet. The collector checks a few likely fields (see `AGENT_IDENTITY_PATHS` in `adapters/azure.py`) and falls back to the project's shared identity. Conditional Access is read from `includeServicePrincipals` only. There is no permission usage data on Azure, so AIS-007 is GCP only.

## Tests

```
opa test src/agent_iam_scanner/rules -v
pytest -q
ruff check .
```

## Licence

Apache 2.0.
