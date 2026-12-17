# Administrative authority over the control plane (Phase 4.5).
#
# This is the policy that closes S-5 and S-6. Policy administration, forced
# registry sweeps and signing as a custodied identity are the operations that
# can change what every later decision will be -- so they require a principal
# that is not an agent, holding the specific role for that operation.
#
# LEAST PRIVILEGE IS REAL HERE, not decorative. The roles are granted
# separately in configuration, so the identity administrator genuinely cannot
# activate a policy and the policy administrator genuinely cannot sign as an
# agent. That is a security property with a test, not a comment.
#
# NOTE ON ROLE NAMES: the authenticator records which roles a principal was
# granted; THIS FILE decides what they permit. A reviewer asking "what can a
# policy_admin do?" reads Rego, not Python.
package agentic_iam.control_plane

import rego.v1

administration := {"policy_id": "cp-administration", "policy_version": "v3"}

# operation -> the role required to perform it.
# ONE map, deliberately. The UNKNOWN_CONTROL_PLANE_OPERATION rule below is
# derived from it, so an operation added anywhere else would be denied as
# unrecognised even while another file allowed it -- and under deny-overrides
# the denial would win, silently.
required_role := {
	"policy_reload": "policy_admin",
	"policy_activate": "policy_admin",
	"policy_deactivate": "policy_admin",
	"ans_sweep": "registry_admin",
	"ans_deregister": "registry_admin",
	"identity_sign": "identity_admin",
	"pdp_query": "enforcement",
	"aem_enforce": "enforcement",

	# Phase 5 / S-7. Reachable by a MACHINE administrator holding
	# `identity_admin`, and separately by a HUMAN holding IAM_ADMIN (see
	# humans.rego). Both paths exist because automation and the seeding
	# scripts have no browser and must not be given one -- but neither is a
	# fallback for the other, and a caller with neither is refused.
	"agent_create": "identity_admin",
	"agent_status_change": "identity_admin",
	"credential_issue": "identity_admin",
	"credential_revoke": "identity_admin",
	"credential_present": "identity_admin",
	"audit_ingest": "identity_admin",

	# Phase 5.5. Rotating the key that signs human approvals. `identity_admin`
	# because it is key custody, and NOT `policy_admin`: the administrator who
	# decides what the rules are should not also be the one who decides which
	# key attests that a human agreed to something.
	"approval_key_rotate": "identity_admin",

	# Amending a loan amount. Its OWN role, held by nobody else. The amount
	# decides how many humans a request needs, so the ability to change it is
	# as consequential as the ability to approve -- and must not arrive as a
	# side effect of administering identity or policy.
	"loan_amend": "loan_admin",

	# Phase 6. Revoking a live mandate is containment, so it sits with the
	# administrator who already governs identity state -- the same authority
	# that can suspend an agent should be able to end its temporary access,
	# and needing two different administrators to contain one agent would be
	# an obstacle at exactly the wrong moment.
	"jit_revoke": "identity_admin",

	# Rotating the key that signs mandates. `identity_admin` for the same
	# reason `approval_key_rotate` is: it is key custody, and the
	# administrator who decides what the rules are should not also decide
	# which key attests what an agent may temporarily do.
	"jit_key_rotate": "identity_admin",

	# An administrator may also ask for a mandate -- for automation and the
	# seeding scripts, which have no browser. `enforcement` rather than an
	# administrative role, because asking for a mandate is an enforcement-path
	# operation and not an administrative one.
	"jit_request": "enforcement",

	# Phase 7. Sweeping expired A2A transactions and reading the ledger's
	# administrative surface. `identity_admin` because it is operational
	# housekeeping over agent activity, alongside `jit_revoke`.
	"a2a_administer": "identity_admin",

	# NOTE WHAT IS DELIBERATELY ABSENT: `a2a_submit`. NO administrator may
	# submit an A2A envelope, however many roles it holds.
	#
	# Receiver binding is enforced by `agent_self.rego` requiring the
	# submitting principal to BE the agent the envelope names. An
	# administrator with a role here would be a privileged bypass of exactly
	# that: `enforcement` can already drive /authorize and /enforce for any
	# subject, and extending it to A2A would let one principal submit an
	# envelope addressed to anybody. The cryptographic binding would still
	# hold, but the authentication half of the binding would not -- and it is
	# the half that stops a captured envelope being presented by whoever
	# captured it.
	#
	# The cost is that automation and the gate must sign as the receiving
	# AGENT rather than as an administrator. That is the correct cost.

	# --- Phase 10: the sensitive READ surface -------------------------
	# Each read domain sits with the administrator who already governs it,
	# so reading never arrives as a side effect of holding an unrelated
	# role. One role per operation, exactly like every entry above.
	#
	# `identity_admin` already creates agents, issues and revokes
	# credentials and ingests audit, so reading those same domains adds no
	# authority it did not already have.
	"identity_read": "identity_admin",
	"credential_read": "identity_admin",
	"audit_read": "identity_admin",
	"approval_read": "identity_admin",
	"grant_read": "identity_admin",

	# Policy with the policy administrator, NOT with identity. Knowing
	# which rules are live is the first half of evading them, and the
	# administrator who activates policy is the one who already knows.
	"policy_read": "policy_admin",

	# Loan records with `loan_admin`, the role that already owns the
	# amount. NOT `identity_admin`: an administrator of agents has no
	# business opening a customer's file, and the fact that it can suspend
	# the agent processing that file does not change the answer.
	"loan_read": "loan_admin",
	"loan_execution_read": "loan_admin",

	# Session Authority. With `identity_admin`, which already suspends and
	# terminates agents: containment is that same authority applied across
	# every protocol at once, and adds nothing the role did not already have.
	"incident_contain": "identity_admin",
	"incident_reinstate": "identity_admin",
	"anomaly_scan": "identity_admin",
	"agent_spawn": "identity_admin",
	"agent_profile_publish": "identity_admin",
	# Automation (the end-to-end gate) submits as the loan administrator,
	# the role that already owns application amounts.
	"loan_workflow_submit": "loan_admin",

	# Phase 13a. The core-banking system onboards customers (branch and
	# batch onboarding have no browser) and reads them. It can NOT review
	# KYC or open documents: those are human operations, below.
	"customer_onboard": "loan_admin",
	"customer_read": "loan_admin",
	# The scheduled list download, under its own role and nothing else.
	"sanctions_read": "sanctions_admin",
	"sanctions_refresh": "sanctions_admin",
}

# Phase 13a. A KYC decision is a PERSON's judgement on evidence they looked
# at, and opening a customer's identity documents is disclosure to a person.
# No machine credential may do either, however many roles it holds.
human_only_operations := {"kyc_review", "kyc_document_read"}

deny contains object.union(administration, {"reason": "MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION"}) if {
	principal_is_administrator
	input.operation in human_only_operations
}

# Operations that belong to HUMANS. An administrator key is a machine
# credential; deciding on behalf of a person is not something it can do,
# however many roles it holds. Excluded from the unknown-operation rule below
# so they are refused as "not yours" rather than "unrecognised".
human_operations := {"approval_decide", "approval_view", "approval_cancel"}

deny contains object.union(administration, {"reason": "MACHINE_MAY_NOT_APPROVE"}) if {
	principal_is_administrator
	input.operation in human_operations
}

allow contains object.union(administration, {"reason": "ADMINISTRATOR_ROLE_GRANTED"}) if {
	principal_is_administrator
	some operation, role in required_role
	input.operation == operation
	has_role(role)
}

# The principal is a genuine, authenticated administrator -- and is not
# permitted THIS operation. Distinguished from an unknown operation so the
# audit trail separates "wrong administrator" from "unrecognised action".
deny contains object.union(administration, {"reason": "MISSING_CONTROL_PLANE_ROLE"}) if {
	principal_is_administrator
	some operation, role in required_role
	input.operation == operation
	not has_role(role)
}

# An operation this policy set does not define. Denied explicitly so that
# adding a route without adding a rule fails CLOSED and says why, rather than
# silently landing on the default.
deny contains object.union(administration, {"reason": "UNKNOWN_CONTROL_PLANE_OPERATION"}) if {
	principal_is_administrator
	not input.operation in object.keys(required_role)
	not input.operation in human_operations
	not input.operation in human_only_operations
}
