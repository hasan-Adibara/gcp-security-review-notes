# GCP security review: the estate is exactly its service account impersonation graph

GCP inverts the IAM problem that AWS estates have: instead of thousands of human identities in one account, you get many projects stitched together by service accounts doing the actual work. That inversion changes what the review is. In AWS I hunt trust policies; in GCP I build the service account impersonation graph, because that graph is where a phished user becomes a production compute admin in two or three hops. My thesis: most GCP estates are one undrawn graph away from a full compromise, and nobody drew the graph because the tooling shows grants per project while attackers read grants across the whole organization.

The mental model I organize the whole review around is the hop economy. In GCP, security posture is not measured in grants -- it is measured in hops between a human identity and a destructive capability. Every `actAs` edge is one hop; every key lying in a repo is a zero-hop edge. The unit matters because defenders audit grants (thousands of rows, all locally reasonable) while attackers traverse hops (two or three moves, each individually unremarkable). An estate can have a beautiful least-privilege story at the grant level and still be one hop from ruin, which is what the closing case shows.

## Key sprawl is the signature failure

A JSON service account key created in 2019 for a CI runner since replaced twice is still valid, still downloadable, and still sitting in someone's home directory or a public repository. Enumeration is mechanical:

```
    gcloud iam service-accounts keys list \
      --iam-account deploy-runner@prod-project.iam.gserviceaccount.com \
      --format="table(keyOrigin, validAfterTime, name)"
```

run for every service account, cross-referenced against key IDs in data access log entries where the client enables them. What makes it worse over time: GCP user-managed keys have no rotation obligation, no password policy, and no expiry, so every key is a permanent credential whose risk compounds as it gets copied around. The absence of the org policy constraint `iam.disableServiceAccountKeyCreation` tells you the sprawl is a policy failure rather than a people failure, and I report it that way. Workload identity federation exists to remove these keys; its absence in 2026 is a finding on its own. When I do find keys, I ask the question that changes severity: can the key holder `getAccessToken` or sign blobs (`roles/iam.serviceAccountTokenCreator`)? Some grants are read-only identities; others are minting machines, and they look identical in a list.

## The actAs graph is the review

For every service account, pull `gcloud iam service-accounts get-iam-policy` and record who holds `roles/iam.serviceAccountTokenCreator` or `roles/iam.serviceAccountUser`. Then walk outward. A user who can actAs an SA that can actAs another SA holding `roles/compute.admin` on production is a three-hop path from a phished workstation to compute control over production. I have drawn this graph in every GCP estate I have reviewed, and it has contained such a path in every one. The mechanism enabling this is the `iam.serviceAccounts.actAs` permission, an escalation primitive hiding inside broad roles: `roles/editor` at project level includes it, which is why "the pipeline just needed editor to work" is the sentence that precedes most of these findings. Present the graph as a diagram, not a table. It is the single slide that gets the remediation budget approved, because executives cannot feel a role binding but they can feel a red arrow from a marketing intern to production. The actAs edges themselves are one Asset Inventory query away from an inventory:

```
    gcloud asset search-all-iam-policies --scope=organizations/123456789 \
      --query="policy:iam.serviceAccounts.actAs" \
      --format="table(resource, binding.role, binding.members)"
```

## The operator's decision path

Fork one: enumerate per-project or org-wide. The tempting option is iterating `get-iam-policy` project by project because the console trains you that way. Wrong turn -- per-project enumeration shows each edge locally but never composes them, and the whole point is composition. `search-all-iam-policies` at org scope is slower (minutes on large orgs) but returns the raw material for the graph in one pass; the per-project walk is for verification afterward, not discovery first.

Fork two, holding a user credential with actAs on some SA: mint the token or map first. The wrong turn is immediately calling `GenerateAccessToken` on the juiciest-looking SA, because that write-shaped admin-activity event from an unexpected principal is the most alert-worthy line in GCP's default logging. The right sequence: read the *target's* IAM policy first (a read event blended into normal automation), confirm what the downstream account can reach, then mint exactly one token inside the agreed test window. One token that proves the three-hop path beats six tokens that prove carelessness.

Fork three: key-based or token-based access. If a user-managed key exists, the tempting path is using it because it is offline and invisible to admin-activity logs in a way tokens are not. But exercising the key stamps its key ID into data-access logs, tying the activity to a credential that will need rotation-debate in the debrief. Where both paths exist, the token route inside the agreed window is the honest one; the key route is only for proving the key still *works* (one `getAccessToken`, then stop).

## The arithmetic of hops and keys

A short-lived token minted via `GenerateAccessToken` is valid for 3600 seconds by default -- one hour of capability per mint, which is why defenders watching for repeated mints outside pipeline windows have a real signal. A user-managed key, by contrast, has an infinite TTL: the key is worth 8,760 hours per year, every year, until someone deletes it, and I have reported keys still valid at 60+ months (the `validAfterTime` field states the age outright). Graph scale is tractable, which is the uncomfortable part: 200 service accounts with 4 actAs bindings each yields roughly 800 edges -- a CSV on one screen, a traversal a script finishes in seconds. Compare that to reading 800 bindings manually during an audit and you see why the graph never gets drawn by the client and always gets drawn by the attacker. And the `roles/editor` self-escalation loop has no arithmetic ceiling: one grant manufactures unlimited grants, which is why I refuse to describe Editor as "just a broad role."

## roles/editor is not a role, it is a confession

Project-level `roles/editor` granted to service accounts "because it worked" deserves its own section because it is simultaneously the most common and least understood grant. Editor includes create, modify, and actAs across nearly every service in the project, which means the holder can create a new service account, attach a stronger role to it, and actAs the result -- a self-escalation loop entirely inside one grant. Broad primitive roles do not just grant access; they grant the ability to manufacture more access. The correct replacement is a purpose-built custom role or the granular service-agent roles, and the migration effort is exactly proportional to how long the shortcut was tolerated. I have never seen the migration take longer than the outage that eventually forced it.

## Org policy is the difference between drift and containment

The constraints I check first: `iam.disableServiceAccountKeyCreation`, `iam.allowedPolicyMemberDomains` (which stops resource trust from accepting principals from domains you do not own -- the control that killed the classic cross-organization confused deputy), `compute.vmExternalIpAccess` for external IP governance, and `compute.disableSerialPortAccess`. Absent org policy means every project drifts independently and containment is whatever happens to exist. The blast-radius argument: org policy is how you make an attacker's compromise of one project stop at one project. Without `allowedPolicyMemberDomains`, a trust configuration in project A can accept an identity from project B or from an external organization entirely, and none of your per-project IAM reviews will catch it, because each one looks locally reasonable. Folder-level inheritance is the force multiplier: set the constraint once at the folder and every future project inherits it on the day it is created, which is the only moment drift has zero cost.

## Where the data plane meets the internet

GCS buckets with `allUsers` or `allAuthenticatedUsers` bindings, BigQuery datasets shared publicly by convenience, and Compute Engine instances with external IPs and default service accounts are the exposure staples. `gcloud storage buckets get-iam-policy` on every bucket, and check whether uniform bucket-level access is enforced -- without it, ACLs and IAM both apply, and the union of two access models is the one attackers probe. Default compute service accounts with editor on the project they run on turn any RCE in an application into project control, the same SSRF-to-identity conversion as AWS metadata, reachable at `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` with the `Metadata-Flavor: Google` header. Disabling the default service account grants and attaching narrowly scoped ones per workload is hours of work that deletes an entire class of finding.

## Audit logging decides the incident's story

Data access audit logs are off by default for most services, so exfiltration queries against BigQuery and object reads against GCS leave no record unless someone enabled them. Admin activity logs are always on but tell you only who changed what, never who read anything. In an estate built around service account automation, the "who read the data" question is the entire investigation. I price data-access log configuration as IR pre-positioning: enabling `DATA_READ` and `DATA_WRITE` on the buckets and datasets that matter converts an unanswerable breach question into a `protoPayload.methodName` query. The consequence: the default logging posture records the attacker's writes and ignores their reads, precisely backwards for an estate whose data sits in objects and tables.

## Opsec cost accounting for the assessor

The GCP noise budget is paid in Cloud Audit Logs. Read-only policy enumeration (`get-iam-policy`, Asset Inventory search) produces admin-activity entries at most and often nothing user-visible -- the cheapest tier; run it at scale. Data reads are priced by the client's configuration: with data-access logs enabled, every bucket read and BigQuery query is a logged event, so sample deliberately; with them disabled, your reads are free -- and that should worry the client more than you. The expensive tier: `GenerateAccessToken`, `SignBlob`, key creation, and `SetIamPolicy` are write-shaped admin events from identities that normally never issue them -- exactly the rows in my detection table. Sequence them in the agreed window; mint once, keep the count defensible. The loudest single act in a GCP review is `SetIamPolicy` on anything -- it changes the estate you were asked to measure -- so it stays theoretical unless the SOW buys it.

## Failure modes during the review

The enumeration fails quietly first: `search-all-iam-policies` on a large org can paginate or hit quotas, and truncation looks like success -- the wrong recovery is graphing what came back; the right one is checking counts against `search-all-resources` totals and re-running per-folder where it came up light. Key listing fails in the other direction: `keys list` shows only user-managed keys, so a "no old keys" conclusion can coexist with a federation misconfiguration nobody checked. The actAs traversal fails most subtly: a binding can exist at folder or org level that project-scoped queries never surface, so a "no path" result is provisional until the org-scope query confirms it. And the token mint can fail with a confusing `Permission denied on Cloud IAM` even when actAs is present -- usually the caller holds the role at project level, not at the *service account resource* level. Wrong recovery: declare the path dead. Right recovery: re-read the binding's resource scope -- the difference between "no path" and "path needs one more hop" is exactly the finding the client pays for.

## Detection surface: what remains observable

The attacks this review hunts leave thin traces; the table is the summary I hand defenders.

| Signal | Telemetry source / field | Meaning | Noise |
|---|---|---|---|
| Token mint via actAs outside pipeline windows | Cloud Audit Logs, `google.iam.admin.v1.GenerateAccessToken` | impersonation in progress | low |
| New user-managed key created | `google.iam.admin.v1.CreateServiceAccountKey` admin log | standing credential minted | near zero |
| Role binding change to wildcard or external domain | `SetIamPolicy` admin activity log | escalation path created | low |
| Metadata token fetch followed by storage read | data access logs on the bucket | SSRF-to-exfil chain | low |
| `allAuthenticatedUsers` binding appears | `SetIamPolicy` on bucket/dataset | public exposure by accident | near zero |

Every row is a log query against fields that already exist; none requires an agent. The honest limitation to state in the report: without data access logs, half this table is empty, and the emptiness is itself the finding.

One engagement shaped how I report GCP: the security team was confident because "we have no long-lived keys" -- true for their CI, which used federation. The actAs graph showed their incident-response automation held `roles/iam.serviceAccountTokenCreator` on nearly every production service account, so whoever triggered an incident playbook controlled the identity everything else trusted. Their least-privilege story was true for keys and false for capability, and no dashboard could have shown the difference, because the unit of their reporting was the grant and the unit of the attack was the hop.

## What I would attach my name to

GCP hands you clean primitives and no forcing function to compose them safely. The estate's security is exactly the impersonation graph, so draw it before someone else walks it.

## The dialectic: GCP's strongest defense, stated properly

The best version of GCP's defense is not the console's IAM pages -- it is the combination few estates assemble: workload identity federation everywhere (no user-managed keys at all), org policy `iam.allowedPolicyMemberDomains` plus `iam.disableServiceAccountKeyCreation` inherited at the folder, short-lived tokens only, data-access logs on the crown-jewel datasets, and Policy Analyzer runs against the impersonation graph on a schedule. Stated honestly, this defense is close to airtight for the identity plane: with zero keys and domain-restricted trust, the classic entry points -- leaked JSON, cross-org confused deputy -- structurally cannot happen. I have seen two estates where they genuinely cannot. The bypass evolution moved to the edges org policy cannot name: default compute service accounts (which federation never touches), service agents with inherited broad grants nobody's graph includes, and the human side -- a phished user with actAs needs no key and no domain violation at all. The defense's own strength created the shift: attackers stopped stealing credentials and started borrowing identities through minting APIs that look identical to automation. Where it genuinely holds: any attack requiring a standing credential or an out-of-domain trust. Where it honestly loses: any estate where the graph was composed grant-by-grant without ever being traversed, because the defense audits units and the attack travels in hops.

## End-to-end trace: one phish to production compute in three hops

Follow one authentication: a phished marketing user, j.doe@corp.tld, 14:02. Hop 1: the user's session runs `gcloud asset search-all-iam-policies --scope=organizations/123 --query="policy:actAs"` from the workstation; admin-activity logs record a read-shaped Asset Inventory call from a principal that never touches it. Hop 2: the result names ci-deployer@prod.iam.gserviceaccount.com holding `iam.serviceAccountUser`; the session calls `GenerateAccessToken` on it -- one write-shaped `google.iam.admin.v1.GenerateAccessToken` row at 14:07, the loudest line in the chain. Hop 3: ci-deployer can actAs prod-orchestrator@, which holds `roles/compute.admin` on the production project; a second mint at 14:09 completes the walk. Hop 4: the token creates a snapshot job -- data leaves with Compute's own credentials, no bucket ACL touched. Total elapsed: seven minutes, two mints, zero keys, zero policy changes, and every log row individually explainable as automation running late. The defense that mattered lived at hop 2: alerting on GenerateAccessToken from a human principal outside pipeline windows. Before and after, the chain is indistinguishable from the estate working normally.

## Actor tiers on the impersonation graph

Script kiddie: runs a leaked-keys scanner, finds a JSON in a public repo, mints tokens in bulk, and triggers every admin-activity alert within an hour -- defenders see a wall of GenerateAccessToken noise and usually catch it. Organized intrusion set: reads the graph first through Asset Inventory (read-shaped, quiet), mints once inside the client's CI window, does the damage with the borrowed identity's normal tooling; their main OPSEC spend is choosing mints that blend with existing pipelines. Advanced/resourced actor: never mints when a key exists, because user-managed keys leave no admin-activity trail on use -- only data-access rows, which most estates never enabled. Their preferred edge is the one nobody drew: a service agent's inherited grant on a project that changed purpose two years ago. What each tier predicts: alert storms (tier one), a single unremarkable mint (tier two), an incident whose first logged event is the exfiltration itself (tier three) -- the argument for enabling data-access logs before you need them.

## Detection engineering: the mint alert

```yaml
title: GenerateAccessToken by Non-Service Identity Outside CI Window
id: 5b9d2c41-8e7a-4f63-b1c2-0a4e7d9f6c88
status: stable
logsource:
    product: gcp
    service: cloud.audit
detection:
    selection:
        protoPayload.methodName: google.iam.admin.v1.GenerateAccessToken
        protoPayload.authenticationInfo.principalEmail|re: '.*@corp\.tld'
    filter_pipeline:
        protoPayload.callerSuppliedUserAgent|contains: 'gcloud-ci'
    condition: selection and not filter_pipeline
```

False-positive budget: break-glass incident playbooks mint tokens legitimately -- the IR automation case above is exactly that pattern. I budget two to five true break-glass mints a month, each triaged against an open incident ticket; on a healthy estate, under ten rows a month. A mint with no corresponding ticket is not noise, it is the finding. If the budget grows past what one analyst can read, the answer is not tuning -- it is shrinking the set of identities allowed to actAs at all.

## What I would hunt next

The hop economy implies surfaces the standard review never touches. Cross-project service agent grants: enumerate `gcloud projects get-iam-policy` for members matching `*.gserviceaccount.com` and diff against the owning project's inventory -- orphaned agent grants are the un-drawn edges. Vertex AI and Cloud Functions service attachments: serverless runtimes carry default identities whose actAs reachability almost never appears in anyone's graph. And the federation trust itself: every `iam.workloadIdentityPoolProvider` is a policy document deciding which external tokens become internal identities -- I would audit those attribute condition strings the way I audit CORS policies, because a loose condition is the same bug with a better font.

## Proof of concept

`v5-poc/gcp-security-review-notes-poc.py` draws the impersonation graph the review should have drawn: fed a `search-all-iam-policies` JSON export (its fixture or yours), it walks hop-paths from a starting principal to compute.admin/owner targets and flags mint chains from humans outside CI. On the fixture it exits 1 with:

```python
    for nxt in sorted(edges.get(p[-1], ())):
        if nxt in p:            # no cycles; mint loops are not a thing
            continue
        np = p + [nxt]
        frontier.append(np)
```

Output: `nodes: 4 principals, edges: 3 grants`, the flagged `PATH j.doe@corp.tld -> ci-deployer@... -> prod-orchestrator@...`, `summary: 2 hop-paths, 2 flagged`.

## The lab

`v5-lab/gcp-security-review-notes-lab.yml` serves the fixture over HTTP and runs the walker; the live-org variant points the same script at a sandbox export from your own org.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
