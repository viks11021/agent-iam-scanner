# AIS-011: an agent identity can grant itself access or act as others.
#
# A role that can change IAM policy or role assignments lets a hijacked agent
# give itself anything (critical). A role that can impersonate other
# identities lets it borrow their access (high).
package ais.ais_011

import data.ais.lib

severity := {"self_grant": "critical", "impersonate": "high"}

reason := {
	"self_grant": "can change IAM policy or role assignments",
	"impersonate": "can act as other identities",
}

deny contains finding if {
	some g in input.grants
	g.identity_id in lib.agent_identity_ids
	p := lib.role_privilege(g.role_id)
	severity[p]
	finding := {
		"rule": "AIS-011",
		"cloud": g.cloud,
		"identity_id": g.identity_id,
		"agent_ids": lib.agents_on(g.identity_id),
		"scope": g.scope,
		"role_id": g.role_id,
		"severity": severity[p],
		"message": sprintf(
			"Agent identity %s has %s at %s, which %s.",
			[lib.display_name(g.identity_id), lib.role_label(g.role_id), g.scope, reason[p]],
		),
		"evidence": [object.get(g, "source_ref", "")],
	}
}
