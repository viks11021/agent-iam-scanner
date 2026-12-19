package ais.ais_004_test

import data.ais.ais_004

graph(role_privilege, agent_identity) := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "bot", "identity_id": agent_identity}],
	"identities": [{"id": "sa-1", "cloud": "gcp", "kind": "custom", "display_name": "sa-1"}],
	"roles": [{"id": "roles/x", "cloud": "gcp", "name": "X", "privilege": role_privilege}],
	"grants": [{"id": "g1", "cloud": "gcp", "identity_id": "sa-1", "role_id": "roles/x", "scope": "projects/p1"}],
}

test_flags_admin_role if {
	count(ais_004.deny) == 1 with input as graph("admin", "sa-1")
}

test_flags_log_tamper_role if {
	some f in ais_004.deny with input as graph("log_tamper", "sa-1")
	contains(f.message, "change logging")
}

test_ignores_self_grant_which_is_ais_011 if {
	count(ais_004.deny) == 0 with input as graph("self_grant", "sa-1")
}

test_ignores_identity_no_agent_uses if {
	count(ais_004.deny) == 0 with input as graph("admin", "sa-other")
}
