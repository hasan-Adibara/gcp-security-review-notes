# GCP Security Review Notes

GCP inverts the IAM problem that AWS estates have: instead of thousands of human identities in one account, you get many projects stitched together by service accounts doing the actual work. That inversion changes what the review is. In AWS I hunt trust policies; in GCP I build the service account impersonation graph, because that graph is where a phished user becomes a production compute admin in two or three hops. My thesis: most GCP estates are one undrawn graph away from a full compromise, and the graph was never drawn because the tooling shows grants per project while attackers read grants across the whole organization.

## Key sprawl is the signature failure

A JSON service account key created in 2019 for a CI runner that has since been replaced twice is still valid, still downloadable, and still sitting in someone's home directory or a public repository. Enumeration is mechanical: `gcloud iam service-accounts keys list --iam-account SA` for every service account, cross-referenced against key IDs in Cloud Audit Logs data access entries where the client enables them. The second-order meaning is temporal: GCP keys have no rotation obligation, no password policy, and no expiry, so every key is a permanent credential whose risk silently compounds as it gets copied around. The absence of the org policy constraint `iam.disableServiceAccountKeyCreation` tells you the sprawl is a policy failure rather than a people failure, and I report it that way. Workload identity federation exists precisely to remove these keys; its absence in 2026 is a finding on its own.

## The actAs graph is the review

For every service account, pull `gcloud iam service-accounts get-iam-policy` and record who holds `roles/iam.serviceAccountTokenCreator` or `roles/iam.serviceAccountUser`. Then walk outward. A user who can actAs a service account which can actAs another service account which holds `roles/compute.admin` on the production project is a three-hop path from a phished workstation to compute control over production. I have drawn this graph in every GCP estate I have reviewed, and it has contained such a path in every one of them. The mechanism enabling this is `iam.serviceAccounts.actAs`, which is an escalation primitive hiding inside broad roles: `roles/editor` at project level includes it, which is why "the pipeline just needed editor to work" is the sentence that precedes most of these findings. Present the graph as a diagram. It is the single slide that gets the remediation budget approved, because executives cannot feel a role binding but they can feel a red arrow from a marketing intern to the production database.

## roles/editor is not a role, it is a confession

Project-level `roles/editor` granted to service accounts "because it worked" deserves its own section because it is simultaneously the most common and least understood grant. Editor includes create, modify, and actAs across nearly every service in the project, which means the holder can create a new service account, attach a stronger role to it, and actAs the result -- a self-escalation loop entirely within one grant. The second-order meaning is that broad primitive roles do not just grant access, they grant the ability to manufacture more access. The correct replacement is a purpose-built custom role or the newer granular service-agent roles, and the migration effort is exactly proportional to how long the shortcut was tolerated.

## Org policy is the difference between drift and containment

The constraints I check first: `iam.disableServiceAccountKeyCreation`, `iam.allowedPolicyMemberDomains` (which stops identity federation from accepting principals from domains you do not own -- this is the control that killed the classic cross-organization confused deputy), `compute.vmExternalIpAccess` for external IP governance, and `compute.disableSerialPortAccess`. Absent org policy means every project drifts independently and containment is whatever happens to exist. The second-order insight is about blast radius architecture: org policy is how you make an attacker's compromise of one project stop at one project. Without `allowedPolicyMemberDomains`, a trust policy in project A can accept an identity from project B or from an external organization entirely, and none of your per-project IAM reviews will catch it, because each one looks locally reasonable.

## Where the data plane meets the internet

GCS buckets with `allUsers` or `allAuthenticatedUsers` bindings, BigQuery datasets shared to public by convenience, and Compute Engine instances with external IPs and default service accounts are the exposure staples. `gsutil iam get` on every bucket, and check whether uniform bucket-level access is enforced -- without it, ACLs and IAM both apply, and the union of two access models is the one attackers probe. Default service accounts with editor on the project they run on turn any RCE in an application into project control, the same SSRF-to-identity conversion pattern as AWS metadata. Disable default service account grants and use narrowly scoped ones per workload.

## Audit logging decides the incident's story

Data access audit logs are off by default for most services, which means the exfiltration query against BigQuery and the object reads against GCS leave no record unless someone enabled them. Admin activity logs are always on but tell you only who changed what, not who read anything. In an environment built around service account automation, the "who read the data" question is the entire investigation. I check logging configuration as an incident-response pre-positioning finding and price it accordingly.

## Closing

GCP hands you clean primitives and no forcing function to compose them safely. The estate's security is exactly the impersonation graph, so draw it before someone else walks it.

-- A service account key with no expiry is not a credential -- it is a piece of your organization that anyone who finds it gets to keep.
