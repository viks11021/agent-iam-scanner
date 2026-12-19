package ais.ais_002_test

import data.ais.ais_002

graph(kind) := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "bot", "identity_id": "sa-1", "source_ref": "r1"}],
	"identities": [{"id": "sa-1", "cloud": "gcp", "kind": kind, "display_name": "compute default"}],
}

test_flags_agent_on_default_identity if {
	some f in ais_002.deny with input as graph("default")
	f.agent_ids == ["a1"]
	contains(f.message, "compute default")
}

test_quiet_on_custom_identity if {
	count(ais_002.deny) == 0 with input as graph("custom")
}
