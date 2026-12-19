package ais.ais_009_test

import data.ais.ais_009

graph(test_identity) := {
	"agents": [
		{"id": "a1", "cloud": "gcp", "scope": "prod-prj", "name": "prod-bot", "identity_id": "sa-prod", "env": "prod"},
		{"id": "a2", "cloud": "gcp", "scope": "test-prj", "name": "test-bot", "identity_id": test_identity, "env": "test"},
	],
	"roles": [],
	"grants": [
		{"id": "g1", "cloud": "gcp", "identity_id": "sa-prod", "role_id": "roles/aiplatform.user", "scope": "projects/prod-prj"},
		{"id": "g2", "cloud": "gcp", "identity_id": "sa-test", "role_id": "roles/aiplatform.user", "scope": "projects/test-prj"},
	],
}

test_flags_test_agent_on_prod_identity if {
	some f in ais_009.deny with input as graph("sa-prod")
	f.agent_ids == ["a2"]
	f.scope == "projects/prod-prj"
}

test_quiet_when_test_agent_stays_in_test if {
	count(ais_009.deny) == 0 with input as graph("sa-test")
}
