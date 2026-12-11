# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Manuel Reyes Bravo
"""How tests/fixtures/r17l/k1e2-twopoint-5 was made (run once; kept for review).

A subset of the real night A campaign 20261118T185202Z (hard/e2-nights/.../runs/k1e2-twopoint):
five jobs, one per verdict pattern seen that night. Every check file is copied byte for byte;
the journal's obs lines and results.json's per-job entries are the real ones, filtered to the
five jobs. Only what a subset changes is rewritten: campaign.json keeps the five jobs (its
registered_from is untouched), so its sha256 changes and the journal start record and
results.json carry the new sha256; results.json's jobs/finished count the five.

  python3 -I tests/fixtures/r17l/make_fixture.py <real campaign dir> <out dir>
"""
import hashlib
import json
import os
import shutil
import sys

JOBS = ["tp-3b120b1e94dd",     # REPRODUCED / NOT_REPRODUCED: fixed_by CONFIRMED
        "tp-0f93ebb3112d",     # NOT_REPRODUCED / NOT_REPRODUCED: WRONG
        "tp-acaa100f9a0c",     # feature_absent at both: UNTESTED
        "tp-34740b90bc12",     # REPRODUCED / REPRODUCED: WRONG (the false positive at F)
        "tp-d388e1d7f046"]     # REPRODUCED / setup_error: UNTESTED


def main(src: str, out: str) -> None:
    os.makedirs(os.path.join(out, "runs", "checks"))
    with open(os.path.join(src, "campaign.json")) as f:
        camp = json.load(f)
    camp["jobs"] = [j for j in camp["jobs"] if j["id"] in JOBS]
    assert len(camp["jobs"]) == len(JOBS)
    body = (json.dumps(camp, indent=1, sort_keys=True) + "\n").encode()
    with open(os.path.join(out, "campaign.json"), "wb") as f:
        f.write(body)
    sha = hashlib.sha256(body).hexdigest()
    lines = []
    with open(os.path.join(src, "runs", "journal.jsonl")) as f:
        for ln in f:
            x = json.loads(ln)
            if x.get("type") == "start":
                x["campaign_sha256"] = sha
            elif x.get("job") not in JOBS:
                continue
            else:
                p = x["obs"]["verdict_path"]
                shutil.copyfile(os.path.join(src, "runs", p), os.path.join(out, "runs", p))
            lines.append(json.dumps(x, sort_keys=True) + "\n")
    with open(os.path.join(out, "runs", "journal.jsonl"), "w") as f:
        f.writelines(lines)
    with open(os.path.join(src, "runs", "results.json")) as f:
        res = json.load(f)
    res["results"] = {k: v for k, v in res["results"].items() if k in JOBS}
    res["campaign_sha256"] = sha
    res["jobs"] = res["finished"] = len(JOBS)
    with open(os.path.join(out, "runs", "results.json"), "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
