"""Download the datasets used in the paper and verify them against their published SHA-256.

    python -m sim.get_data            # both: full UNSW-NB15 (~590 MB) and the train/test partition (~10 MB)

Sources:
  * Full UNSW-NB15 capture (UNSW-NB15_1..4.csv, with IPs and timestamps): Git LFS objects of the
    public mirror github.com/jamshaid120/UNSW_NB15-Complete-dataset. Official site:
    https://research.unsw.edu.au/projects/unsw-nb15-dataset
  * Train/test partition: github.com/InitRoot/UNSW_NB15 (UNSW_NB15.zip).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import urllib.request
import zipfile

FULL = "https://media.githubusercontent.com/media/jamshaid120/UNSW_NB15-Complete-dataset/main/"
FILES = {  # file -> SHA-256 of the Git LFS object
    "UNSW-NB15_1.csv": "7d851bbeabd27894ce39c8e78835c73341fc946652fb7743b9eff193b55eb511",
    "UNSW-NB15_2.csv": "6130ad02873cc6069ae695cf2844f2e8c2e9a9a1b7532dd82ab8f202757cacf8",
    "UNSW-NB15_3.csv": "ae990a96c3dfcd425ce2801aadb1727a34d5e0ae6d8215dbcdae60dedfaef640",
    "UNSW-NB15_4.csv": "cdf563692d51d405541dd659ddcdad9fa01f001f05fe9fc4b67f00ca12fbc96a",
    "NUSW-NB15_features.csv": "c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce",
    "UNSW-NB15_LIST_EVENTS.csv": "5b40f8128e2c87e691157c76debde04c328b0eb66bab97f1e7e17625f84497f2",
}
PARTITION = "https://github.com/InitRoot/UNSW_NB15/raw/master/UNSW_NB15.zip"


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url: str, path: str) -> None:
    if not os.path.exists(path):
        print("downloading", url)
        urllib.request.urlretrieve(url, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full-dir", default="unsw_full")
    ap.add_argument("--partition-dir", default="unsw")
    a = ap.parse_args()
    os.makedirs(a.full_dir, exist_ok=True)
    for f, want in FILES.items():
        p = os.path.join(a.full_dir, f)
        fetch(FULL + f, p)
        got = sha256(p)
        print(f"{f}: {os.path.getsize(p):,} bytes, sha256 {got[:16]}...", "OK" if want == got else "MISMATCH")
    os.makedirs(a.partition_dir, exist_ok=True)
    z = os.path.join(a.partition_dir, "UNSW_NB15.zip")
    fetch(PARTITION, z)
    zipfile.ZipFile(z).extractall(a.partition_dir)
    print("partition extracted to", a.partition_dir)


if __name__ == "__main__":
    main()
