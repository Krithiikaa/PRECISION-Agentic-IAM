"""Customers, KYC and sanctions screening -- the bank's own records (Phase 13a).

Replaces the simulated KYC adapter. Nothing here is synthetic: customers are
onboarded by an authenticated loan officer, documents are the files actually
uploaded, verification is a different person's recorded decision, and
screening runs against the official UN and OFAC lists as downloaded.

What is NOT here, and why: identity verification against UIDAI / CKYC / NSDL
needs licensed access this bank does not have. A KYC officer inspecting the
documents is the control that stands in that gap, and it is recorded as such.
"""
