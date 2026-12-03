"""Immutable source of the 2.0.10 S1 private continuation."""
RUN = 46833579483
HEAD = "4904bd12695f0e0c0bf8d858f15895e385ed8655"
GENESIS = "b007c26dcb1347e713f1649e54e68b5c1a71b583a8e52a706e048f8f493513f6"
ORDINAL = 1
MANIFEST = 821838671
MANIFEST_BYTES = 818
MANIFEST_SHA = "d57d80175405c46756d344ef2f8390bf5c7d14650bee26c723249a75e1fa6ed6"
PART = 821836125
SIZE = 1280238535
SHA = "4e36b91f2013cc7b5b4462d50a8803c47fd584b2c1bc0a5b38d884500a3d44be"
IDENTITY = "37b1b6891434980de696de7bdc6f3df1e9f51897699c5c0fee6ac135de775889"
CLAIM = 821143151
CLAIM_BYTES = 830
CLAIM_SHA = "60dd822e329824e1263b781edaf00b95218ece438e2a1fd2dda8ddb97204123c"
TICKET = 821130884
TICKET_SHA = "8b2f82a7d8cbaabbf93a4e098ff1df8e7406804d04d9373f3eb44075a9b1d815"
ACK = 821124964
RETRY_AT = 1796211408
FRONTIER_BEFORE = 92620
FRONTIER_AFTER = REMAINING = 48065
INPUT_COUNT = 1269364
WORKER = 143296764021
RECEIVER = 143296764015
CERTIFIER = 143409639088
OUTCOME = 15595816176
STEM = "r210-46833579483-a1-s01-"
SELECTOR = {"origin_run": RUN, "ordinal": 1, "manifest_id": MANIFEST, "manifest_sha": MANIFEST_SHA}
REVIEW_REF = "refs/heads/bare-personal-2.0.10-s1-review.2"
JOB = "Verify original private checkpoint receipt"
STEP = "Verify original S1 bytes and four anonymous routes"

ACK_SHA = "5bd37e6c15c358ceb77ce936f4a31fe897bd083f1cd15c6e080bcbc3eadd9f7c"
OUTCOME_BYTES = 1281511131
OUTCOME_SHA = "93d5d762931c033b6001015bf0c0344d29ecd1c20da7abdca9cabfdc3f0e7625"
PARENT_CLAIM_FIELDS = {"prior_claim_asset_id": CLAIM, "prior_claim_sha": CLAIM_SHA}
SOURCE_PATHS = (
    "preflight28/signing", "preflight28/collector/production.py", "preflight28/control/apk_seal.py",
    "preflight209/terminal.py", "checkpoint.py", "build_trial.py", "preflight28/graph", "preflight28/limits/guard.py",
    "preflight28/transport/prepare.py", "preflight28/bridge/check_archive.py", "preflight209/retained209.py",
    "preflight209/setup.sh", "preflight209/upstream.py", "preflight209/upstream-lock.json",
    "preflight209/depot_marker.py", "preflight209/webp_cache_key.py", "preflight209/checkpoint209.py",
    "preflight209/input_state.py", "preflight209/builder_environment.py", "preflight209/apt_bootstrap.sh",
    "preflight209/apt_index_seed.py", "preflight209/apt_package_seed.py", "preflight209/install_apt_indexes.sh",
    "preflight209/install_saved_package.py", "preflight209/normal_six.py", "preflight209/read_six_pack.py",
    "preflight209/six-pack-pin.json", "preflight28/transport/recipes",
)

import ast
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

from checkpoint209 import encode, require
import retry210


def selector(raw):
    return fixed_selector(raw, SELECTOR)


def fixed_selector(raw, selected):
    if raw is None or raw == "":
        return None

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "Duplicate external checkpoint field")
        return obj

    require(isinstance(raw, str) and len(raw) <= 512 and
            encode(json.loads(raw, object_pairs_hook=unique)) == encode(selected),
            "Unreviewed external checkpoint or old producer")
    return selected.copy()


def fixed_apk_checks(source):
    # The new route reads the original ticket bytes. Leave every other
    # verification, signing and publication operation byte-for-byte comparable.
    parsed = ast.parse(source)
    routes = [item for item in parsed.body if isinstance(item, ast.FunctionDef) and item.name == "route"]
    require(len(routes) == 1, "Missing or repeated APK owner route")
    route = routes[0]
    lines = source.splitlines(keepends=True)
    fixed = "".join(lines[:route.lineno-1] + ["# owner registration route\n"] + lines[route.end_lineno:])
    old = "route(document(args.ticket), document(args.ledger), ctx"
    new = "route(args.ticket, document(args.ledger), ctx"
    require((fixed.count(old), fixed.count(new)) in ((5, 0), (0, 5)),
            "Unexpected APK verification callers")
    return fixed.replace(old, new)


def compatible_checkout(head):
    repo = Path(__file__).resolve().parents[1]
    git = ["git", "-C", str(repo)]
    require(re.fullmatch("[0-9a-f]{40}", head) and head not in (HEAD, retry210.HEAD) and
            subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip() == head and
            all(subprocess.run(git + ["merge-base", "--is-ancestor", ancestor, head], check=False).returncode == 0
                for ancestor in (HEAD, retry210.HEAD)),
            "The selected recovery commit is not a descendant of the S1 producer")
    for rev in (HEAD, head):
        tree = subprocess.check_output(git + ["ls-tree", "-z", rev, "--", *SOURCE_PATHS])
        require(len(tree.rstrip(b"\0").split(b"\0")) == len(SOURCE_PATHS), "Missing fixed build inputs")
        qc = subprocess.check_output(git + ["show", rev + ":preflight209/owner_apk.py"], text=True)
        checks = fixed_apk_checks(qc)
        if rev == HEAD:
            original, original_checks = tree, checks
        else:
            require(tree == original, "The producer and reader have different source preparation or checkpoint inputs")
            require(checks == original_checks, "The producer and reader have different APK QC, signing or handoff checks")


def physical_origin(api, run_id=RUN, head=HEAD):
    import owner
    path = f"{api.BASE}/actions/runs/{run_id}"
    prior = api.metadata(path + "/attempts/1")
    owner.require(prior["id"] == run_id and prior["run_attempt"] == 1 and prior["head_sha"] == head and
                  prior["head_branch"] == owner.BRANCH and prior["path"] == owner.WORKFLOW and
                  prior["repository"]["id"] == prior["head_repository"]["id"] == owner.REPO_ID and
                  prior["event"] == "workflow_dispatch" and owner.owner_account(prior["actor"]) and
                  (prior["status"], prior["conclusion"]) == ("completed", "failure"),
                  "The physical S1 origin has changed")
    # An attempt-one endpoint remains addressable after a rerun. Independently
    # check the current run to exclude concurrent or completed replacement attempts.
    latest = api.metadata(path)
    require(latest["id"] == run_id and latest["run_attempt"] == 1 and latest["head_sha"] == head and
            (latest["status"], latest["conclusion"]) == ("completed", "failure"), "Different latest origin attempt")
    return prior


def origin_owner(api, release, prior=None):
    """Read the three private physical originals and reconstruct the exact cold claim."""
    import owner
    prior = prior or physical_origin(api)
    created, closed = owner.instant(prior["created_at"]), owner.instant(prior["updated_at"])
    _, ticket = owner.doc(api, release, owner.ticket_name(HEAD, None), TICKET, TICKET_SHA, created)
    nonce = ticket["registration_nonce"]
    require(ticket["collector_ack_asset_id"] in (ACK, "lookup") and ticket["collector_ack_sha"] == ACK_SHA,
            "Original ticket names a different acknowledgement")
    _, ack = owner.doc(api, release, f"{owner.CAMPAIGN}-ack-{nonce}.json", ACK, ACK_SHA, created)
    owner.validate_route(ticket, ack, head=HEAD, genesis=GENESIS, created=created, now=closed, resume=None)
    holder = owner.holder_fields(HEAD, GENESIS, RUN, TICKET, TICKET_SHA, ACK, ACK_SHA, nonce)
    claim_sha = owner.sha(owner.encode(holder))
    require(len(owner.encode(holder)) == CLAIM_BYTES and claim_sha == CLAIM_SHA,
            "Reconstructed origin differs from the independently retrieved owner claim")
    aid, claim = owner.doc(api, release, owner.CLAIM, CLAIM, CLAIM_SHA, closed, producer_claim=True)
    require(aid == CLAIM and owner.encode(claim) == owner.encode(holder), "Different original physical owner claim")
    return ticket, ack, claim


def verify_origin(api, release):
    """Check stopped original attempt and all physical output routes before recertifying its private S1."""
    import owner
    prior = physical_origin(api)
    require(not any(r["name"] == owner.claim_name(SELECTOR) for r in release["assets"]),
            "A successor already owns this S1 checkpoint")
    root = f"{api.BASE}/actions/runs/{RUN}"
    page = api.metadata(root + "/attempts/1/jobs?per_page=100")
    real = {
        143296411052: ("Verify new generation and bind owner registration", "success"),
        143296598163: ("slot01 / Check owner lease, retention and free storage before interval", "success"),
        WORKER: ("slot01 / Compile APK slot 1", "success"),
        RECEIVER: ("slot01 / Receive private checkpoint slot 1", "success"),
        CERTIFIER: ("slot01 / Certify exact private result", "failure"),
        143409719768: ("Check terminal certificate", "failure"),
    }
    jobs = page["jobs"]
    require(page["total_count"] == len(jobs) == len({j["id"] for j in jobs}) <= 100 and
            all(j["run_id"] == RUN and j["run_attempt"] == 1 and j["head_sha"] == HEAD and
                j["status"] == "completed" for j in jobs) and
            {j["id"]: (j["name"],j["conclusion"]) for j in jobs if j["conclusion"] != "skipped"} == real,
            "Original compute, independent receipt, closure or subsequent slots differ")
    artifacts = api.metadata(root + "/artifacts?per_page=100")
    rows = artifacts["artifacts"]
    permitted = {OUTCOME: ("outcome", OUTCOME_BYTES, OUTCOME_SHA),
                 15581870876: ("key", 2285, "3330b4240ae59b6d6e60b4fa794523904026091ac939077a2afd7a6df452faf3"),
                 15581211844: ("descriptor", 12480, "20209d4f06ea12b7e7e4c35639b6a06683e03323a91fea7971c7dbc54207dd16")}
    # A temporary transport may already have expired. The independently
    # re-read private manifest and bytes are the retained source.
    require(artifacts["total_count"] == len(rows) == len({r["id"] for r in rows}) <= len(permitted) and
            all(r["id"] in permitted and (r["name"], r["size_in_bytes"], r["digest"]) ==
                (STEM + permitted[r["id"]][0], permitted[r["id"]][1], "sha256:" + permitted[r["id"]][2])
                for r in rows), "Unexpected origin Artifact or terminal deposit")
    caches = api.metadata(f"{api.BASE}/actions/caches?" + urlencode(dict(
        key=f"{owner.CAMPAIGN}-terminal-{RUN}-1-s", ref="refs/heads/"+owner.BRANCH, per_page=100)))
    require(caches["total_count"] == 0 and caches["actions_caches"] == [], "Original terminal cache exists")
    prefix = f"r210-{RUN}-a1-s"
    allowed = {STEM + "manifest.json", STEM + "p00", STEM + "intent.json"}
    names = [r["name"] for r in release["assets"] if r["name"].startswith(prefix)]
    require(len(names) == len(allowed) and set(names) == allowed, "Original Draft has unexpected checkpoint or APK assets")
    # The producer records the intended size and hash before writing the part.
    import io
    intent = encode(dict(expected(), parts=[{"bytes": SIZE, "sha256": SHA}]))
    intent_name = STEM + "intent.json"
    row = api.asset_info(release, intent_name, len(intent), owner.sha(intent))
    buf = io.BytesIO()
    api.download(row["id"], len(intent), owner.sha(intent), buf)
    require(buf.getvalue() == intent, "Original S1 intent differs from the proved archive")
    origin_owner(api, release, prior)
    retry210.check_replacement(api, release)
    return prior


def expected():
    part = dict(id=PART, name=STEM+'p00', bytes=SIZE, sha256=SHA)
    return dict(schema='bare-personal-210-checkpoint-v1', key=f'bare-personal-210-{RUN}-1-checkpoint-s1',
                run=RUN, attempt=1, ordinal=1, producer_sha=HEAD, parent_sha=GENESIS,
                parent_identity=GENESIS, proof_sha=IDENTITY, identity=IDENTITY,
                format='tar.zst', next_has_headroom=True, bytes=SIZE, sha256=SHA, parts=[part])
