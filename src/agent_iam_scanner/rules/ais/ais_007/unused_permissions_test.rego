package ais.ais_007_test

import data.ais.ais_007

graph(used, total) := {
	"agents": [{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "bot", "identity_id": "sa-1"}],
	"identities": [{"id": "sa-1", "cloud": "gcp", "kind": "custom", "display_name": "sa-1"}],
	"roles": [{"id": "roles/editor", "cloud": "gcp", "name": "Editor", "privilege": "admin"}],
	"usage": [{"identity_id": "sa-1", "role_id": "roles/editor", "permissions_total": total, "permissions_used": used, "window_days": 90}],
}

test_flags_low_usage if {
	some f in ais_007.deny with input as graph(3, 4000)
	contains(f.message, "3 of 4000")
}

test_quiet_when_most_permissions_used if {
	count(ais_007.deny) == 0 with input as graph(9, 10)
}
