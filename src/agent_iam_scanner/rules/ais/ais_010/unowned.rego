# AIS-010: nobody owns an agent.
#
# No owner label or tag on the agent, and no owner or sponsor on its
# identity. Unowned agents are the ones nobody cleans up.
package ais.ais_010

import data.ais.lib

identity_owned(id) if {
	i := lib.identity(id)
	object.get(i, "owner", null) != null
	i.owner != ""
}

agent_owned(a) if {
	object.get(a, "owner", null) != null
	a.owner != ""
}

deny contains finding if {
	some a in input.agents
	not agent_owned(a)
	not identity_owned(a.identity_id)
	finding := {
		"rule": "AIS-010",
		"cloud": a.cloud,
		"identity_id": a.identity_id,
		"agent_ids": [a.id],
		"scope": a.scope,
		"role_id": "",
		"message": sprintf("Agent %s has no owner label and its identity has no owner.", [a.name]),
		"evidence": [object.get(a, "source_ref", "")],
	}
}
