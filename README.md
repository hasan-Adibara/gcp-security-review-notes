# GCP Security Review Notes

Notes on reviewing GCP organizations and standalone projects, from engagements against GCP-heavy estates. GCP's model inverts the usual problem: instead of thousands of IAM identities in one account, you get many projects with service accounts doing the work, so the review pivots around service account keys, impersonation graphs, and org policy defaults that nobody tightened on day one.

## Where GCP actually fails

Service account key sprawl is the signature problem. A JSON key created in 2019 for a CI runner that was replaced twice since then is still valid, still downloadable, and still sitting in someone's home directory. Enumerate with `gcloud iam service-accounts keys list --iam- account SA`, check `Valid After` and `Valid Before`, and cross-reference key IDs against actual usage in Cloud Audit Logs if the client enables data access logs. The second recurring failure is `roles/editor` granted to service accounts at project level because "it worked". That role includes `iam.serviceAccounts.actAs`, which makes it an escalation primitive, not just broad access.

## Impersonation chains are the review

The highest-value exercise is building the actAs graph. For every service account, pull `gcloud iam service-accounts get-iam-policy` and record who holds `roles/iam.serviceAccountTokenCreator` or `roles/iam.serviceAccountUser`. Then walk: user A can actAs SA-B; SA-B can actAs SA-C; SA-C has `roles/compute.admin` on the production project. That is a three-hop path from a phished user to compute control, and it exists in most GCP estates I have reviewed because the graph was never drawn. Draw it. Present it as a diagram in the report; it is the single slide that gets budget approved.

## Org policy and VPC-

SC Check the org policy constraints that matter for containment: `iam.disableServiceAccountKeyCreation` (if absent, key sprawl is a policy failure, not a people failure), `iam.allowedPolicyMemberDomains` for domain-restricted sharing, and `compute.vmExternalIpAccess` in projects that should not have public VMs. VPC Service Controls perimeters deserve attention too, but test them honestly: a perimeter with a dry-run policy or an ingress rule for a service account that any project can impersonate is a perimeter in name only. I have seen VPC-SC praised in a board deck while the ingress rule allowed the entire org's users into the restricted project.

## What scanners miss Scanners flag

primitive roles and old keys, which is fine, but they miss metadata and GKE specifics that decide real chains: whether workload workloads can hit the metadata server for tokens (and whether header-based request protection is enforced on GKE clusters), whether OS Login is enabled so that a compromised IAM principal becomes shell on VMs, and whether Cloud Audit Logs data access events exist at all. Without data access logs you cannot answer "what did the attacker's key actually read", which is the question every incident response starts with. Flag logging gaps as their own finding with that framing.

## Detection and reporting angle Report

the impersonation graph as the primary deliverable and individual over- grants as supporting evidence. Detection recommendations should center on `SetIamPolicy` and `GenerateAccessToken` audit events, alerting on token creator calls from principals that have never used them before. When quantifying impact, name the specific projects and data the end of the chain reaches, not "potential lateral movement".

Scope and authorization. These notes assume an authorized review with read-only IAM roles across the assessed org or projects. Any metadata or workload- level testing requires that workload to be explicitly in scope## A note on standalone projects Not every GCP estate has an organization; many smaller deployments are standalone projects where org policy does not exist and the review scope is one project's IAM. That changes the recommendations rather than the findings: without org policy, the constraint work moves to project-level policy and to habits (no key creation outside automation, no primitive roles), and the report should say explicitly which containment controls are unavailable at that tier. I have also seen standalone projects later folded into an org where nothing was cleaned up, so ask whether an org migration is planned - pre-migration is the cheapest time to fix IAM.  .