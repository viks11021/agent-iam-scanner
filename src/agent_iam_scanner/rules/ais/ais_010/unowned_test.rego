package ais.ais_010_test

import data.ais.ais_010

graph(agent_owner, identity_owner) := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "bot", "identity_id": "sa-1", "owner": agent_owner, "source_ref": "r1"}],
	"identities": [{"id": "sa-1", "cloud": "gcp", "kind": "custom", "owner": identity_owner}],
}

test_flags_agent_with_no_owner_anywhere if {
	count(ais_010.deny) == 1 with input as graph(null, null)
}

test_owner_label_on_agent_is_enough if {
	count(ais_010.deny) == 0 with input as graph("team-ai", null)
}

test_owner_on_identity_is_enough if {
	count(ais_010.deny) == 0 with input as graph(null, "user-123")
}
