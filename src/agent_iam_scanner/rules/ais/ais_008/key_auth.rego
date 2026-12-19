# AIS-008: an agent identity can sign in with a key or secret.
#
# User-managed service account keys and client secrets can be copied and
# used from anywhere, and they outlive the agent.
package ais.ais_008

import data.ais.lib

deny contains finding if {
	some id in lib.agent_identity_ids
	i := lib.identity(id)
	object.get(i, "key_auth", false) == true
	finding := {
		"rule": "AIS-008",
		"cloud": i.cloud,
		"identity_id": id,
		"agent_ids": lib.agents_on(id),
		"scope": "",
		"role_id": "",
		"message": sprintf("Agent identity %s has user-managed keys or secrets.", [lib.display_name(id)]),
		"evidence": [object.get(i, "source_ref", "")],
	}
}
