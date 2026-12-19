# AIS-009: a test or demo agent can reach production.
#
# Flags a non-production agent whose identity holds a grant on a scope where
# a production agent runs. Test agents get less care and should not carry
# production access.
package ais.ais_009

import data.ais.lib

prod_scopes contains a.scope if {
	some a in input.agents
	object.get(a, "env", "") == "prod"
}

reaching(a) := [g |
	some g in input.grants
	g.identity_id == a.identity_id
	some s in prod_scopes
	contains(g.scope, s)
]

deny contains finding if {
	some a in input.agents
	object.get(a, "env", "") in lib.non_prod_envs
	grants := reaching(a)
	count(grants) > 0
	roles := sort({lib.role_label(g.role_id) | some g in grants})
	scopes := sort({g.scope | some g in grants})
	finding := {
		"rule": "AIS-009",
		"cloud": a.cloud,
		"identity_id": a.identity_id,
		"agent_ids": [a.id],
		"scope": concat(", ", scopes),
		"role_id": "",
		"message": sprintf(
			"%s agent %s can reach production: it has %s at %s.",
			[a.env, a.name, concat(", ", roles), concat(", ", scopes)],
		),
		"evidence": array.concat([object.get(a, "source_ref", "")], sort({object.get(g, "source_ref", "") | some g in grants})),
	}
}
