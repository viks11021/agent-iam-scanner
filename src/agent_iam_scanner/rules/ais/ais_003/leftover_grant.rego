# AIS-003: bindings left behind.
#
# Two cases:
#   1. A grant to a principal that no longer exists (GCP "deleted:" members,
#      Azure role assignments whose principal shows as Unknown).
#   2. A grant to an agent identity that no live agent uses any more.
package ais.ais_003

privileged := {"admin", "self_grant", "impersonate", "log_tamper"}

role_privilege(role_id) := r.privilege if {
	some r in input.roles
	r.id == role_id
} else := "unknown"

role_label(role_id) := r.name if {
	some r in input.roles
	r.id == role_id
	r.name != ""
} else := role_id

severity(role_id) := "high" if role_privilege(role_id) in privileged

else := "medium"

used_by_agent(id) if {
	some a in input.agents
	a.identity_id == id
}

# Case 1: principal is gone.
deny contains finding if {
	some g in input.grants
	some i in input.identities
	i.id == g.identity_id
	i.exists == false
	finding := {
		"rule": "AIS-003",
		"cloud": g.cloud,
		"identity_id": g.identity_id,
		"agent_ids": [],
		"scope": g.scope,
		"role_id": g.role_id,
		"severity": severity(g.role_id),
		"message": sprintf(
			"%s is still granted at %s to a principal that no longer exists.",
			[role_label(g.role_id), g.scope],
		),
		"evidence": [g.source_ref],
	}
}

# Case 2: agent identity with no agent.
deny contains finding if {
	some i in input.identities
	i.kind == "agent_native"
	i.exists == true
	not used_by_agent(i.id)
	some g in input.grants
	g.identity_id == i.id
	finding := {
		"rule": "AIS-003",
		"cloud": g.cloud,
		"identity_id": i.id,
		"agent_ids": [],
		"scope": g.scope,
		"role_id": g.role_id,
		"severity": severity(g.role_id),
		"message": sprintf(
			"Agent identity %s still has %s at %s, but no live agent uses it.",
			[i.display_name, role_label(g.role_id), g.scope],
		),
		"evidence": [g.source_ref, i.source_ref],
	}
}
