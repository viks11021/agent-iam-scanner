# AIS-007: an agent identity uses very little of a role it holds.
#
# Based on permission usage data (GCP IAM Recommender). If an agent has used
# under 10% of a role's permissions over the window, the role is too big.
package ais.ais_007

import data.ais.lib

deny contains finding if {
	some u in input.usage
	u.identity_id in lib.agent_identity_ids
	u.permissions_total > 0
	u.permissions_used * 10 < u.permissions_total
	window := object.get(u, "window_days", 90)
	finding := {
		"rule": "AIS-007",
		"cloud": lib.identity_cloud(u.identity_id),
		"identity_id": u.identity_id,
		"agent_ids": lib.agents_on(u.identity_id),
		"scope": "",
		"role_id": u.role_id,
		"message": sprintf(
			"Agent identity %s used %d of %d permissions in %s over %d days.",
			[lib.display_name(u.identity_id), u.permissions_used, u.permissions_total, lib.role_label(u.role_id), window],
		),
		"evidence": [object.get(u, "source_ref", "")],
	}
}
