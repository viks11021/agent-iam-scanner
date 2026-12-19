# AIS-006: data access logs are off where agents run.
#
# Without data read logs (GCP DATA_READ audit logs, Azure RequestResponse or
# allLogs diagnostic settings) nobody can tell afterwards what an agent read.
package ais.ais_006

ai_services := {"aiplatform.googleapis.com", "allServices", "Microsoft.CognitiveServices"}

logged(a) if {
	some lc in input.log_configs
	lc.cloud == a.cloud
	lc.service in ai_services
	lc.read_logged == true
	in_scope(lc, a)
}

in_scope(lc, a) if lc.scope == a.scope

in_scope(lc, a) if startswith(a.id, lc.scope)

unlogged_by_scope[key] := ids if {
	some a in input.agents
	not logged(a)
	key := [a.cloud, a.scope]
	ids := sort([b.id | some b in input.agents; b.cloud == a.cloud; b.scope == a.scope; not logged(b)])
}

deny contains finding if {
	some key, ids in unlogged_by_scope
	finding := {
		"rule": "AIS-006",
		"cloud": key[0],
		"identity_id": "",
		"agent_ids": ids,
		"scope": key[1],
		"role_id": "",
		"message": sprintf("Data read logs are off for the AI service in %s, where %d agents run.", [key[1], count(ids)]),
		"evidence": [],
	}
}
