package ais.ais_006_test

import data.ais.ais_006

agents := [
	{"id": "a1", "cloud": "gcp", "scope": "p1", "name": "one", "identity_id": "x"},
	{"id": "a2", "cloud": "gcp", "scope": "p1", "name": "two", "identity_id": "y"},
	{"id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acc/projects/p/agents/a3", "cloud": "azure", "scope": "s1", "name": "three", "identity_id": "z"},
]

test_one_finding_per_unlogged_scope if {
	findings := ais_006.deny with input as {"agents": agents, "log_configs": []}
	count(findings) == 2
	some f in findings
	f.scope == "p1"
	f.agent_ids == ["a1", "a2"]
}

test_gcp_data_read_logs_clear_it if {
	lcs := [
		{"cloud": "gcp", "scope": "p1", "service": "aiplatform.googleapis.com", "read_logged": true, "write_logged": true},
		{"cloud": "azure", "scope": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acc", "service": "Microsoft.CognitiveServices", "read_logged": true, "write_logged": true},
	]
	count(ais_006.deny) == 0 with input as {"agents": agents, "log_configs": lcs}
}

test_write_only_logging_is_not_enough if {
	lcs := [{"cloud": "gcp", "scope": "p1", "service": "allServices", "read_logged": false, "write_logged": true}]
	some f in ais_006.deny with input as {"agents": agents, "log_configs": lcs}
	f.scope == "p1"
}
