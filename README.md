# agent-iam-scanner

A read-only scanner for the identity side of AI agents on GCP and Azure.

It finds every agent, works out which identity it runs as, and flags the gaps that cloud security posture tools tend to miss: several agents sharing one identity, grants left behind for identities that no longer exist, broad roles on agent identities, no deny policy or access boundary above them, and missing audit logs for what they touch.

It never writes to your cloud. Fixes are meant to go out as Terraform pull requests that a person reviews.

## Status

v0.1 is the engine and the first two rules, running on a saved graph. Live collection from GCP and Azure comes next.

| Rule | What it flags | Default severity |
| --- | --- | --- |
| AIS-001 | Several agents share one identity | High |
| AIS-003 | Grants to deleted principals, or to an agent identity no agent uses | Medium (High for privileged roles) |

Nine more rules are planned for v1: default identities, broad or log-tampering roles, missing guardrails, missing data access logs, unused permissions, key-based access, test agents on production identities, unowned AI resources and self-granting identities.

## How it works

```
GCP / Azure APIs -> adapter -> neutral graph (JSON) -> Rego rules (OPA) -> findings -> table / JSON
```

Adapters map cloud records to seven neutral types: Agent, Identity, Grant, Role, Guardrail, LogConfig and Usage. Rules are written in Rego and only see those types, so the same rule works on both clouds.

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

`examples/broken_estate.json` is a made-up estate with the problems the rules look for. `examples/clean_estate.json` should give no findings.

## Tests

```
opa test src/agent_iam_scanner/rules -v
pytest -q
ruff check .
```

## Licence

Apache 2.0.
