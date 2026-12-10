# GCP security review: the estate is exactly its service account impersonation graph

GCP inverts the IAM problem that AWS estates have: instead of thousands of human identities in one account, you get many projects stitched together by service accounts doing the actual work. That inversion changes what the review is. In AWS I hunt trust policies; in GCP I build the service account impersonation graph, because that graph is where a phished user becomes a production compute admin in two or three hops. My thesis: most GCP estates are one undrawn graph away from a full compromise, and the graph was never drawn because the tooling shows grants per project while attackers read grants across the whole organization.

The mental model I organize the whole review around is the hop economy. In GCP, security posture is not measured in grants -- it is measured in hops between a human identity and a destructive capability. Every `actAs` edge is one hop; every key lying in a repo is a zero-hop edge. The unit matters because defenders audit grants (thousands of rows, all locally reasonable) while attackers traverse hops (two or three moves, each individually unremarkable). An estate can have a beautiful least-privilege story at the grant level and still be one hop from ruin, which is exactly what the incident-response case at the end of these notes demonstrates.

## Key sprawl is the signature failure

A JSON service account key created in 2019 for a CI runner that has since been replaced twice is still valid, still downloadable, and still sitting in someone's home directory or a public repository. Enumeration is mechanical:

```
    gcloud iam service-accounts keys list \
      --iam-account deploy-runner@prod-project.iam.gserviceaccount.com \
      --format="table(keyOrigin, validAfterTime, name)"
```

run for every service account, cross-referenced against key IDs in Cloud Audit Logs data access entries where the client enables them. What makes it worse over time: GCP user-managed keys have no rotation obligation, no password policy, and no expiry, so every key is a permanent credential whose risk compounds silently as it gets copied around. The absence of the org policy constraint `iam.disableServiceAccountKeyCreation` tells you the sprawl is a policy failure rather than a people failure, and I report it that way. Workload identity federation exists precisely to remove these keys; its absence in 2026 is a finding on its own. When I do find keys, I ask the question that changes the severity: can the key holder `getAccessToken` or sign blobs (`roles/iam.serviceAccountTokenCreator`)? Some key grants are read-only identities; others are minting machines, and they look identical in a list.

## The actAs graph is the review

For every service account, pull `gcloud iam service-accounts get-iam-policy` and record who holds `roles/iam.serviceAccountTokenCreator` or `roles/iam.serviceAccountUser`. Then walk outward. A user who can actAs a service account which can actAs another service account which holds `roles/compute.admin` on the production project is a three-hop path from a phished workstation to compute control over production. I have drawn this graph in every GCP estate I have reviewed, and it has contained such a path in every one of them. The mechanism enabling this is the `iam.serviceAccounts.actAs` permission, an escalation primitive hiding inside broad roles: `roles/editor` at project level includes it, which is why "the pipeline just needed editor to work" is the sentence that precedes most of these findings. Present the graph as a diagram, not a table. It is the single slide that gets the remediation budget approved, because executives cannot feel a role binding but they can feel a red arrow from a marketing intern to the production database. The actAs edges themselves are one Asset Inventory query away from an inventory:

```
    gcloud asset search-all-iam-policies --scope=organizations/123456789 \
      --query="policy:iam.serviceAccounts.actAs" \
      --format="table(resource, binding.role, binding.members)"
```

## The operator's decision path

Fork one: enumerate per-project or org-wide. The tempting option is iterating `get-iam-policy` project by project because the console workflow trains you that way. Wrong turn -- per-project enumeration shows each edge locally but never composes them, and the whole point is composition. `search-all-iam-policies` at org scope is slower (minutes on large orgs) but returns the raw material for the graph in one pass; the per-project walk is for verification afterward, not discovery first.

Fork two, on holding a user credential with actAs on some service account: mint the token or map first. The wrong turn is immediately calling `GenerateAccessToken` on the juiciest-looking SA, because that write-shaped admin-activity event from an unexpected principal is the single most alert-worthy line in GCP's default logging. The right sequence: read the *target's* IAM policy first (a read event blended into normal automation), confirm what the downstream account can reach, then mint exactly one token inside the agreed test window. One token that proves the three-hop path beats six tokens that prove carelessness.

Fork three: key-based or token-based access. If a user-managed key exists, the tempting path is using it because it is offline and invisible to admin-activity logs in a way tokens are not. But exercising the key stamps its key ID into data-access logs, tying the activity to a credential that will need rotation-debate in the debrief. Where both paths exist, the token route inside the agreed window is the honest one; the key route is only for demonstrating the key still *works* (one `getAccessToken`, then stop).

## The arithmetic of hops and keys

Some numbers frame the hop economy. A short-lived access token minted via `GenerateAccessToken` is valid for 3600 seconds by default -- one hour of capability per mint, which is why defenders watching for repeated mints outside pipeline windows have a real signal. A user-managed key, by contrast, has an infinite TTL: comparing the two, the key is worth 8,760 hours per year, every year, until someone deletes it, and I have reported keys still valid at 60+ months (the `validAfterTime` field states the age outright). Graph scale is tractable, which is the uncomfortable part: an org with 200 service accounts and an average of 4 actAs bindings each yields roughly 800 edges -- a CSV that fits on one screen and a traversal that a script finishes in seconds. Compare that to the manual effort of reading 800 bindings during an audit and you see why the graph never gets drawn by the client and always gets drawn by the attacker. And the `roles/editor` self-escalation loop has no arithmetic ceiling: one grant manufactures unlimited grants, which is why I refuse to describe Editor as "just a broad role."

## roles/editor is not a role, it is a confession

Project-level `roles/editor` granted to service accounts "because it worked" deserves its own section because it is simultaneously the most common and least understood grant. Editor includes create, modify, and actAs across nearly every service in the project, which means the holder can create a new service account, attach a stronger role to it, and actAs the result -- a self-escalation loop entirely inside one grant. Broad primitive roles do not just grant access; they grant the ability to manufacture more access. The correct replacement is a purpose-built custom role or the granular service-agent roles, and the migration effort is exactly proportional to how long the shortcut was tolerated. I have never seen the migration take longer than the outage that eventually forced it.

## Org policy is the difference between drift and containment

The constraints I check first: `iam.disableServiceAccountKeyCreation`, `iam.allowedPolicyMemberDomains` (which stops resource trust from accepting principals from domains you do not own -- the control that killed the classic cross-organization confused deputy), `compute.vmExternalIpAccess` for external IP governance, and `compute.disableSerialPortAccess`. Absent org policy means every project drifts independently and containment is whatever happens to exist. The blast-radius argument: org policy is how you make an attacker's compromise of one project stop at one project. Without `allowedPolicyMemberDomains`, a trust configuration in project A can accept an identity from project B or from an external organization entirely, and none of your per-project IAM reviews will catch it, because each one looks locally reasonable. Folder-level inheritance is the force multiplier: set the constraint once at the folder and every future project inherits it on the day it is created, which is the only moment drift has zero cost.

## Where the data plane meets the internet

GCS buckets with `allUsers` or `allAuthenticatedUsers` bindings, BigQuery datasets shared publicly by convenience, and Compute Engine instances with external IPs and default service accounts are the exposure staples. `gcloud storage buckets get-iam-policy` on every bucket, and check whether uniform bucket-level access is enforced -- without it, ACLs and IAM both apply, and the union of two access models is the one attackers probe. Default compute service accounts with editor on the project they run on turn any RCE in an application into project control, the same SSRF-to-identity conversion as AWS metadata, reachable at `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` with the `Metadata-Flavor: Google` header. Disabling the default service account grants and attaching narrowly scoped ones per workload is hours of work that deletes an entire class of finding.

## Audit logging decides the incident's story

Data access audit logs are off by default for most services, which means the exfiltration query against BigQuery and the object reads against GCS leave no record unless someone enabled them. Admin activity logs are always on but tell you only who changed what, never who read anything. In an environment built around service account automation, the "who read the data" question is the entire investigation. I price data-access log configuration as incident-response pre-positioning: enabling `DATA_READ` and `DATA_WRITE` on the buckets and datasets that matter converts an unanswerable breach question into a `protoPayload.methodName` query. The consequence: in GCP the default logging posture records the attacker's writes and ignores their reads, which is precisely backwards for an estate whose data sits in objects and tables.

## Opsec cost accounting for the assessor

The GCP noise budget is paid in Cloud Audit Logs, and the denominations are clear. Read-only policy enumeration (`get-iam-policy`, Asset Inventory search) produces admin-activity entries at most and often nothing user-visible -- the cheapest tier, and you can run it at scale. Data reads are priced differently depending on the client's configuration: with data-access logs enabled, every bucket read and BigQuery query is a logged event, so sample deliberately instead of bulk-downloading; with them disabled, your reads are free -- which should worry the client more than you. The expensive tier: `GenerateAccessToken`, `SignBlob`, key creation, and `SetIamPolicy` changes are write-shaped admin events from identities that normally never issue them, and they are exactly the rows in my own detection table. Sequence them in the agreed window, mint once, and keep the count defensible in the debrief. The loudest single act in a GCP review is `SetIamPolicy` on anything -- it changes the estate you were asked to measure -- so it stays theoretical unless the SOW explicitly buys it.

## Failure modes during the review

The enumeration fails quietly first: `search-all-iam-policies` on a large org can paginate or hit API quotas, and truncation looks like success -- the wrong recovery is graphing what came back; the right one is checking the result count against `asset search-all-resources` totals and re-running per-folder where the org query came up light. Key listing fails in the other direction: `keys list` shows only user-managed keys, so a "no old keys" conclusion can coexist with a federation misconfiguration nobody checked. The actAs traversal fails most subtly: a binding can exist at folder or org level that project-scoped queries never surface, so a "no path" result from project enumeration is provisional until the org-scope query confirms it. And the token mint can fail with a confusing `Permission denied on Cloud IAM` even when actAs is present -- the usual cause is the target SA also needing `iam.serviceAccountUser` on itself or the caller lacking it at the *service account resource* level rather than the project level. Wrong recovery: declare the path dead. Right recovery: re-read the binding's resource scope, because the difference between "no path" and "path needs one more hop" is exactly the finding the client pays for.

## Detection surface: what remains observable

The attacks this review hunts leave thin but real traces, and the table is the summary I hand defenders.

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| Token mint via actAs outside pipeline windows | Cloud Audit Logs, `google.iam.admin.v1.GenerateAccessToken` | impersonation in progress | low |
| New user-managed key created | `google.iam.admin.v1.CreateServiceAccountKey` admin log | standing credential minted | near zero |
| Role binding change to wildcard or external domain | `SetIamPolicy` admin activity log | escalation path created | low |
| Metadata token fetch followed by storage read | data access logs on the bucket | SSRF-to-exfil chain | low |
| `allAuthenticatedUsers` binding appears | `SetIamPolicy` on bucket/dataset | public exposure by accident | near zero |

Every row is a log-based query against fields that already exist; none requires an agent. The honest limitation to state in the report: without data access logs, half this table is empty, and the emptiness is itself the finding.

One engagement shaped how I report GCP: the client's security team was confident because "we have no long-lived keys" -- true for their CI, which used federation. The actAs graph showed their incident-response automation held `roles/iam.serviceAccountTokenCreator` on nearly every production service account, so that whoever triggered an incident playbook controlled the identity that everything else trusted. Their least-privilege story was true for keys and false for capability, and no dashboard they owned could have shown the difference, because the unit of their reporting was the grant and the unit of the attack was the hop.

## What I would attach my name to

GCP hands you clean primitives and no forcing function to compose them safely. The estate's security is exactly the impersonation graph, so draw it before someone else walks it.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
