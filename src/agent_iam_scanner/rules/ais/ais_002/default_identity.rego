# AIS-002: an agent runs as a default identity.
#
# Default identities (the Compute Engine default service account, the Agent
# Engine service agent, a shared project identity) are used by many things
# and usually hold broad roles. An agent should have an identity of its own.
package ais.ais_002

import data.ais.lib

deny contains finding if {
	some a in input.agents
	i := lib.identity(a.identity_id)
	i.kind == "default"
	finding := {
		"rule": "AIS-002",
		"cloud": a.cloud,
		"identity_id": a.identity_id,
		"agent_ids": [a.id],
		"scope": a.scope,
		"role_id": "",
		"message": sprintf("Agent %s runs as the default identity %s.", [a.name, lib.display_name(a.identity_id)]),
		"evidence": [object.get(a, "source_ref", ""), object.get(i, "source_ref", "")],
	}
}
