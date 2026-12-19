# AIS-001: several agents share one identity.
#
# If one agent is compromised, the attacker gets everything every other
# agent on that identity can do. Each agent should run as its own identity.
package ais.ais_001

non_prod_envs := {"test", "demo", "dev", "sandbox"}

agent_ids_by_identity[id] := ids if {
	some a in input.agents
	id := a.identity_id
	ids := sort([b.id | some b in input.agents; b.identity_id == id])
}

display_name(id) := i.display_name if {
	some i in input.identities
	i.id == id
	i.display_name != ""
} else := id

mixes_non_prod(agents) if {
	some a in agents
	a.env in non_prod_envs
}

note(agents) := " Includes test or demo agents." if mixes_non_prod(agents)

else := ""

deny contains finding if {
	some id, ids in agent_ids_by_identity
	count(ids) > 1
	agents := [a | some a in input.agents; a.identity_id == id]
	finding := {
		"rule": "AIS-001",
		"cloud": agents[0].cloud,
		"identity_id": id,
		"agent_ids": ids,
		"scope": agents[0].scope,
		"role_id": "",
		"message": sprintf("%d agents share the identity %s.%s", [count(ids), display_name(id), note(agents)]),
		"evidence": sort([a.source_ref | some a in agents]),
	}
}
