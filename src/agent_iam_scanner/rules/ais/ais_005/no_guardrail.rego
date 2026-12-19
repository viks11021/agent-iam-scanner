# AIS-005: no guardrail above an agent identity.
#
# Allow grants are only half the picture. A deny policy, principal access
# boundary, deny assignment or Conditional Access policy caps what an agent
# can do even after someone grants it too much.
package ais.ais_005

import data.ais.lib

deny contains finding if {
	some id in lib.agent_identity_ids
	i := lib.identity(id)
	object.get(i, "exists", true) == true
	not lib.guarded(id)
	finding := {
		"rule": "AIS-005",
		"cloud": i.cloud,
		"identity_id": id,
		"agent_ids": lib.agents_on(id),
		"scope": "",
		"role_id": "",
		"message": sprintf("No deny policy, access boundary or Conditional Access policy covers %s.", [lib.display_name(id)]),
		"evidence": [object.get(i, "source_ref", "")],
	}
}
