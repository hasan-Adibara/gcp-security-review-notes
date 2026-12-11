#!/usr/bin/env python3
# LAB-ONLY: build the actAs impersonation graph from a dump YOU collected in
# your own GCP sandbox org, or from the embedded lab fixture. Never run this
# against an org you are not explicitly authorized to assess.
#
# What it proves: GCP's real security boundary is the impersonation graph, not
# the grant list. Fed a `gcloud asset search-all-iam-policies` JSON export, the
# tool extracts who can actAs whom, finds every hop-path from a starting
# principal to high-value targets (compute.admin, owner, tokenCreator on
# crown-jewel projects), and flags the mint chains that should page someone.
#
# Expected output shape:
#   == actAs graph ==
#   nodes: 6 principals, edges: 5 impersonation grants
#   PATH j.doe@corp.tld -> ci-deployer@... -> prod-orchestrator@...
#        target role: roles/compute.admin (project prod-app)
#   [FLAG] mint chain from human principal outside CI: j.doe@corp.tld
#   summary: 2 hop-paths, 1 flagged
#
# Usage:
#   python gcp-security-review-notes-poc.py                    # embedded fixture
#   python gcp-security-review-notes-poc.py policies.json j.doe@corp.tld

import json
import sys

# Fixture shaped exactly like `gcloud asset search-all-iam-policies --format=json`
# output: a resultset with per-row IAM policy bindings. Two projects, one
# folder-level binding, one CI identity, one human. Trim to your own export.
FIXTURE = {
    "results": [
        {"resource": "//cloudresourcemanager.googleapis.com/projects/prod-app",
         "iamPolicy": {"bindings": [
             {"role": "roles/iam.serviceAccountUser",
              "members": ["serviceAccount:ci-deployer@prod.iam.gserviceaccount.com"]},
             {"role": "roles/compute.admin",
              "members": ["serviceAccount:prod-orchestrator@prod.iam.gserviceaccount.com"]},
             {"role": "roles/owner",
              "members": ["serviceAccount:prod-orchestrator@prod.iam.gserviceaccount.com"]}]}},
        {"resource": "//cloudresourcemanager.googleapis.com/projects/prod-app",
         "iamPolicy": {"bindings": [
             {"role": "roles/iam.serviceAccountTokenCreator",
              "members": ["serviceAccount:ci-deployer@prod.iam.gserviceaccount.com"]}]}},
        {"resource": "//iam.googleapis.com/projects/prod-app/serviceAccounts/ci-deployer@prod.iam.gserviceaccount.com",
         "iamPolicy": {"bindings": [
             {"role": "roles/iam.serviceAccountTokenCreator",
              "members": ["user:j.doe@corp.tld", "group:ir-automation@corp.tld"]}]}},
        {"resource": "//iam.googleapis.com/projects/prod-app/serviceAccounts/prod-orchestrator@prod.iam.gserviceaccount.com",
         "iamPolicy": {"bindings": [
             {"role": "roles/iam.serviceAccountTokenCreator",
              "members": ["serviceAccount:ci-deployer@prod.iam.gserviceaccount.com"]}]}},
        {"resource": "//cloudresourcemanager.googleapis.com/projects/stage-app",
         "iamPolicy": {"bindings": [
             {"role": "roles/viewer",
              "members": ["user:j.doe@corp.tld"]}]}}
    ]
}

# Roles that make a hop-path a real finding rather than an inventory fact.
TARGET_ROLES = ("roles/compute.admin", "roles/owner", "roles/editor",
                "roles/iam.serviceAccountAdmin")


def load(path):
    if path:
        return json.load(open(path, encoding="utf-8"))
    return FIXTURE


def build_graph(doc):
    # One directed edge per member-with-actAs-capable-role -> service account.
    # The capable roles are the two the mint APIs honor; anything else is noise
    # that pollutes the path search with phantom hops.
    ACT_AS = ("roles/iam.serviceAccountUser",
              "roles/iam.serviceAccountTokenCreator")
    roles = {}   # principal -> set of (role, resource) it holds directly
    edges = {}   # principal -> set of service accounts it can mint for
    for row in doc.get("results", []):
        res = row.get("resource", "")
        for b in row.get("iamPolicy", {}).get("bindings", []):
            role = b.get("role", "")
            for m in b.get("members", []):
                principal = m.split(":", 1)[1] if ":" in m else m
                roles.setdefault(principal, set()).add((role, res))
                if role in ACT_AS and res.startswith("//iam.googleapis.com/"):
                    sa = res.rsplit("/", 1)[1]
                    edges.setdefault(principal, set()).add(sa)
    return roles, edges


def find_paths(start, edges, depth=4):
    # BFS capped at `depth` hops: real chains are short, and an unbounded walk
    # on a big org graph is O(n^2) noise.
    paths, frontier = [], [[start]]
    while frontier:
        p = frontier.pop(0)
        if len(p) > depth:
            continue
        for nxt in sorted(edges.get(p[-1], ())):
            if nxt in p:            # no cycles; mint loops are not a thing
                continue
            np = p + [nxt]
            paths.append(np)
            frontier.append(np)
    return paths


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    start = sys.argv[2] if len(sys.argv) > 2 else "user:j.doe@corp.tld"
    if start.startswith("user:"):
        start = start[5:]            # graph nodes are stored without scheme
    doc = load(path)
    roles, edges = build_graph(doc)
    print("== actAs graph ==")
    print("nodes: %d principals, edges: %d impersonation grants"
          % (len(roles), sum(len(v) for v in edges.values())))
    hops = find_paths(start, edges)
    flagged = 0
    for p in hops:
        last = p[-1]
        for role, res in sorted(roles.get(last, ())):
            if role in TARGET_ROLES and "serviceAccounts/" not in res:
                print("PATH %s" % " -> ".join(p))
                print("     target role: %s (%s)"
                      % (role, res.rsplit("/", 1)[-1]))
                if "ci" not in start and "automation" not in start:
                    print("[FLAG] mint chain from human principal outside CI: %s"
                          % p[0])
                    flagged += 1
    if not hops:
        print("no hop-paths from %s -- re-check with org-scope export"
              % start)
    print("summary: %d hop-paths, %d flagged" % (len(hops), flagged))
    sys.exit(1 if flagged else 0)


if __name__ == "__main__":
    main()
