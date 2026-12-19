package ais.ais_011_test

import data.ais.ais_011

graph(role_privilege) := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "bot", "identity_id": "sa-1"}],
	"identities": [{"id": "sa-1", "cloud": "gcp", "kind": "custom", "display_name": "sa-1"}],
	"roles": [{"id": "roles/x", "cloud": "gcp", "name": "X", "privilege": role_privilege}],
	"grants": [{"id": "g1", "cloud": "gcp", "identity_id": "sa-1", "role_id": "roles/x", "scope": "projects/p1"}],
}

test_self_grant_is_critical if {
	some f in ais_011.deny with input as graph("self_grant")
	f.severity == "critical"
}

test_impersonate_is_high if {
	some f in ais_011.deny with input as graph("impersonate")
	f.severity == "high"
}

test_quiet_on_write_role if {
	count(ais_011.deny) == 0 with input as graph("write")
}
