package ais.ais_003_test

import data.ais.ais_003

grant(id, identity_id, role_id, scope) := {
	"id": id,
	"cloud": "azure",
	"identity_id": identity_id,
	"role_id": role_id,
	"scope": scope,
	"source_ref": id,
}

orphaned := {
	"agents": [],
	"identities": [
		{"id": "gone-1", "kind": "unknown", "exists": false, "display_name": ""},
		{"id": "gone-2", "kind": "unknown", "exists": false, "display_name": ""},
	],
	"roles": [
		{"id": "contributor", "name": "Contributor", "privilege": "admin"},
		{"id": "reader", "name": "Reader", "privilege": "read"},
	],
	"grants": [
		grant("g1", "gone-1", "contributor", "/mg/demo"),
		grant("g2", "gone-2", "reader", "/subs/s1"),
	],
}

dormant := {
	"agents": [{"id": "a1", "cloud": "azure", "scope": "s1", "identity_id": "agent-live"}],
	"identities": [
		{"id": "agent-live", "kind": "agent_native", "exists": true, "display_name": "live"},
		{"id": "agent-old", "kind": "agent_native", "exists": true, "display_name": "old", "source_ref": "id-old"},
	],
	"roles": [],
	"grants": [
		grant("g1", "agent-live", "cs-user", "/subs/s1"),
		grant("g2", "agent-old", "cs-user", "/subs/s1"),
	],
}

clean := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "identity_id": "sa-1"}],
	"identities": [{"id": "sa-1", "kind": "custom", "exists": true, "display_name": "sa-1"}],
	"roles": [],
	"grants": [grant("g1", "sa-1", "roles/aiplatform.user", "p1")],
}

test_flags_grants_to_deleted_principals if {
	count(ais_003.deny) == 2 with input as orphaned
}

test_privileged_orphan_is_high if {
	some f in ais_003.deny with input as orphaned
	f.identity_id == "gone-1"
	f.severity == "high"
}

test_read_orphan_is_medium if {
	some f in ais_003.deny with input as orphaned
	f.identity_id == "gone-2"
	f.severity == "medium"
}

test_flags_agent_identity_with_no_agent if {
	findings := ais_003.deny with input as dormant
	count(findings) == 1
	some f in findings
	f.identity_id == "agent-old"
}

test_quiet_on_clean_graph if {
	count(ais_003.deny) == 0 with input as clean
}
