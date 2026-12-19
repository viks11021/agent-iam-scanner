# AIS-004: an agent identity holds a broad or log-tampering role.
#
# Owner, Editor, Contributor and similar roles let a hijacked agent change
# almost anything. Roles that edit log sinks or diagnostic settings let it
# hide what it did. Self-granting and impersonation roles are AIS-011.
package ais.ais_004

import data.ais.lib

flagged := {"admin", "log_tamper"}

reason := {
	"admin": "a broad admin-level role",
	"log_tamper": "a role that can change logging",
}

deny contains finding if {
	some g in input.grants
	g.identity_id in lib.agent_identity_ids
	p := lib.role_privilege(g.role_id)
	p in flagged
	finding := {
		"rule": "AIS-004",
		"cloud": g.cloud,
		"identity_id": g.identity_id,
		"agent_ids": lib.agents_on(g.identity_id),
		"scope": g.scope,
		"role_id": g.role_id,
		"message": sprintf(
			"Agent identity %s has %s (%s) at %s.",
			[lib.display_name(g.identity_id), lib.role_label(g.role_id), reason[p], g.scope],
		),
		"evidence": [object.get(g, "source_ref", "")],
	}
}
