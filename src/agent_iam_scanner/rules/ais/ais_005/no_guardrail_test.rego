package ais.ais_005_test

import data.ais.ais_005

base := {
	"agents": [
		{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "one", "identity_id": "serviceAccount:one@p1.iam.gserviceaccount.com"},
		{"id": "a2", "cloud": "gcp", "scope": "p1", "name": "two", "identity_id": "principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/1/locations/eu/reasoningEngines/2"},
	],
	"identities": [
		{"id": "serviceAccount:one@p1.iam.gserviceaccount.com", "cloud": "gcp", "kind": "custom"},
		{"id": "principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/1/locations/eu/reasoningEngines/2", "cloud": "gcp", "kind": "agent_native"},
	],
}

with_guardrail(covers) := object.union(base, {"guardrails": [{"id": "d1", "cloud": "gcp", "kind": "deny_policy", "scope": "p1", "covers": covers}]})

test_flags_every_unguarded_agent_identity if {
	count(ais_005.deny) == 2 with input as object.union(base, {"guardrails": []})
}

test_exact_id_covers_one if {
	count(ais_005.deny) == 1 with input as with_guardrail(["serviceAccount:one@p1.iam.gserviceaccount.com"])
}

test_prefix_pattern_covers_agent_identities if {
	findings := ais_005.deny with input as with_guardrail(["principal://agents.global.org-1.system.id.goog/*"])
	count(findings) == 1
	some f in findings
	startswith(f.identity_id, "serviceAccount:")
}

test_star_covers_everyone if {
	count(ais_005.deny) == 0 with input as with_guardrail(["*"])
}

test_guardrail_in_other_cloud_does_not_count if {
	g := object.union(base, {"guardrails": [{"id": "d1", "cloud": "azure", "kind": "deny_assignment", "scope": "s", "covers": ["*"]}]})
	count(ais_005.deny) == 2 with input as g
}
