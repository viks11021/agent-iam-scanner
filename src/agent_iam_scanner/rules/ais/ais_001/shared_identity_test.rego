package ais.ais_001_test

import data.ais.ais_001

shared := {
	"agents": [
		{"id": "a1", "cloud": "gcp", "scope": "p1", "identity_id": "sa-shared", "env": "prod", "source_ref": "r1"},
		{"id": "a2", "cloud": "gcp", "scope": "p1", "identity_id": "sa-shared", "env": "test", "source_ref": "r2"},
		{"id": "a3", "cloud": "gcp", "scope": "p1", "identity_id": "sa-own", "env": "prod", "source_ref": "r3"},
	],
	"identities": [{"id": "sa-shared", "display_name": "shared-sa"}],
}

separate := {
	"agents": [
		{"id": "a1", "cloud": "azure", "scope": "s1", "identity_id": "mi-1", "env": "prod", "source_ref": "r1"},
		{"id": "a2", "cloud": "azure", "scope": "s1", "identity_id": "mi-2", "env": "prod", "source_ref": "r2"},
	],
	"identities": [],
}

test_flags_shared_identity if {
	findings := ais_001.deny with input as shared
	count(findings) == 1
	some f in findings
	f.identity_id == "sa-shared"
	f.agent_ids == ["a1", "a2"]
}

test_notes_test_agent_on_shared_identity if {
	some f in ais_001.deny with input as shared
	contains(f.message, "test or demo")
}

test_quiet_when_each_agent_has_its_own_identity if {
	count(ais_001.deny) == 0 with input as separate
}
