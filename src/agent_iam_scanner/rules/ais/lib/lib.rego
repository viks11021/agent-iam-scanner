# Helpers shared by the rules. The engine ignores this package when it
# collects findings, because it has no entry in the catalogue.
package ais.lib

non_prod_envs := {"test", "demo", "dev", "sandbox", "staging"}

# An identity counts as an agent identity when a live agent runs as it, or
# when the cloud made it for an agent.
agent_identity_ids contains a.identity_id if {
	some a in input.agents
}

agent_identity_ids contains i.id if {
	some i in input.identities
	i.kind == "agent_native"
	object.get(i, "exists", true) == true
}

identity(id) := i if {
	some i in input.identities
	i.id == id
}

display_name(id) := i.display_name if {
	some i in input.identities
	i.id == id
	object.get(i, "display_name", "") != ""
} else := id

role_privilege(role_id) := r.privilege if {
	some r in input.roles
	r.id == role_id
} else := "unknown"

role_label(role_id) := r.name if {
	some r in input.roles
	r.id == role_id
	object.get(r, "name", "") != ""
} else := role_id

agents_on(identity_id) := sort([a.id | some a in input.agents; a.identity_id == identity_id])

identity_cloud(id) := c if {
	some i in input.identities
	i.id == id
	c := i.cloud
} else := c if {
	some a in input.agents
	a.identity_id == id
	c := a.cloud
}

# A guardrail entry is an identity id, "*" for everyone, or a pattern that
# ends in "*" and matches by prefix.
covers(entry, id) if entry == id

covers("*", _)

covers(entry, id) if {
	endswith(entry, "*")
	entry != "*"
	startswith(id, trim_suffix(entry, "*"))
}

guarded(id) if {
	some g in input.guardrails
	g.cloud == identity_cloud(id)
	some entry in g.covers
	covers(entry, id)
}
