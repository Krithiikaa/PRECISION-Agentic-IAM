# Human authority over customers, KYC and sanctions screening (Phase 13a).
#
# MAKER and CHECKER are different roles AND different people:
#
#   LOAN_OFFICER   onboards a customer and uploads their documents (maker).
#   KYC_OFFICER    opens the documents, disposes of sanctions matches, and
#                  verifies or rejects the customer (checker) -- never for a
#                  customer they onboarded themselves.
#
# `input.target.created_by` is the maker of record, read from the CUSTOMER
# ROW by the guard. A request body cannot reach it. An unknown customer has
# no maker of record (not a string) and matches no allow: fail closed.
#
# Neither role is a superset of the other. A KYC officer cannot onboard (so
# cannot be their own maker), and a loan officer cannot review KYC or open
# documents. The same separation is refused again by the service and by a
# CHECK constraint on the customers table.
package agentic_iam.control_plane

import rego.v1

kyc := {"policy_id": "cp-kyc", "policy_version": "v1"}

# --- maker ------------------------------------------------------------------
allow contains object.union(kyc, {"reason": "LOAN_OFFICER_MAY_ONBOARD"}) if {
	principal_is_human
	input.operation == "customer_onboard"
	has_human_role("LOAN_OFFICER")
}

# --- reading customer records ------------------------------------------------
customer_readers := {"LOAN_OFFICER", "KYC_OFFICER", "AUDITOR"}

allow contains object.union(kyc, {"reason": "HUMAN_MAY_READ_CUSTOMERS"}) if {
	principal_is_human
	input.operation == "customer_read"
	some role in customer_readers
	has_human_role(role)
}

# Opening the document FILES: the checker who must inspect them, and the
# auditor who must be able to re-inspect what was relied on. Not the loan
# officer: having uploaded a file is not a reason to keep reading it.
allow contains object.union(kyc, {"reason": "HUMAN_MAY_OPEN_KYC_DOCUMENTS"}) if {
	principal_is_human
	input.operation == "kyc_document_read"
	some role in {"KYC_OFFICER", "AUDITOR"}
	has_human_role(role)
}

# --- checker -----------------------------------------------------------------
allow contains object.union(kyc, {"reason": "KYC_OFFICER_MAY_REVIEW"}) if {
	principal_is_human
	input.operation == "kyc_review"
	has_human_role("KYC_OFFICER")
	is_string(input.target.created_by)
	not kyc_self_review
}

kyc_self_review if input.target.created_by == input.principal.username

deny contains object.union(kyc, {"reason": "KYC_MAKER_MAY_NOT_REVIEW"}) if {
	principal_is_human
	input.operation == "kyc_review"
	kyc_self_review
}

deny contains object.union(kyc, {"reason": "KYC_UNKNOWN_CUSTOMER"}) if {
	principal_is_human
	input.operation == "kyc_review"
	not is_string(input.target.created_by)
}

# --- sanctions lists ------------------------------------------------------------
allow contains object.union(kyc, {"reason": "HUMAN_MAY_READ_SANCTIONS_LISTS"}) if {
	principal_is_human
	input.operation == "sanctions_read"
	some role in {"KYC_OFFICER", "AUDITOR"}
	has_human_role(role)
}

# Refreshing only ADDS current data and re-screens; it can never clear a
# customer. It sits with the KYC officer, the role that acts on the results.
allow contains object.union(kyc, {"reason": "KYC_OFFICER_MAY_REFRESH_LISTS"}) if {
	principal_is_human
	input.operation == "sanctions_refresh"
	has_human_role("KYC_OFFICER")
}

# --- diagnostic refusals ------------------------------------------------------
# A real role reaching outside its domain gets a reason naming that, instead
# of falling through to default-deny looking like an unknown operation.
kyc_role_for := {
	"customer_onboard": {"LOAN_OFFICER"},
	"customer_read": customer_readers,
	"kyc_document_read": {"KYC_OFFICER", "AUDITOR"},
	"kyc_review": {"KYC_OFFICER"},
	"sanctions_read": {"KYC_OFFICER", "AUDITOR"},
	"sanctions_refresh": {"KYC_OFFICER"},
}

deny contains object.union(kyc, {"reason": "HUMAN_ROLE_MAY_NOT_PERFORM_KYC_OPERATION"}) if {
	principal_is_human
	some operation, roles in kyc_role_for
	input.operation == operation
	not kyc_holds_any(roles)
}

kyc_holds_any(roles) if {
	some role in roles
	has_human_role(role)
}
