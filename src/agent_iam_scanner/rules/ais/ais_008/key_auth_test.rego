package ais.ais_008_test

import data.ais.ais_008

graph(key_auth) := {
	"agents": [{"id": "a1", "cloud": "azure", "scope": "s1", "name": "bot", "identity_id": "sp-1"}],
	"identities": [{"id": "sp-1", "cloud": "azure", "kind": "service_principal", "display_name": "bot-sp", "key_auth": key_auth}],
}

test_flags_identity_with_keys if {
	count(ais_008.deny) == 1 with input as graph(true)
}

test_quiet_without_keys if {
	count(ais_008.deny) == 0 with input as graph(false)
}
