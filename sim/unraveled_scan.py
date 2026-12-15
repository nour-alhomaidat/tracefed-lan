"""Scan the Unraveled (DAPT2021) labelled network flows and report where the attacks are.

Usage:
    py -3.13 -m sim.unraveled_scan --data "dataset\\unraveled" --out "results\\unraveled_scan"

Some rows contain unquoted commas inside free-text fields (server names, user agents),
so they have more fields than the header. Columns left of the first free-text column are
read by position from the left, all others (including the labels) from the right.

Writes to --out:
    columns.txt        header of the first file
    bad_rows.txt       a few rows with the wrong number of fields (for checking)
    label_counts.csv   per file: count of every Stage / Activity / Signature value
    attack_flows.csv   every flow whose Stage is not benign
    summary.txt        short summary (send this and attack_flows.csv back)
"""
import argparse
import csv
import glob
import os
import sys
from collections import Counter, defaultdict

LABELS = ["Stage", "Activity", "Signature", "DefenderResponse"]
KEEP = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_packets", "bidirectional_bytes"]
TEXT = ["application_name", "application_category_name", "requested_server_name",
        "client_fingerprint", "server_fingerprint", "user_agent", "content_type"]

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def is_benign(v):
    return str(v).strip().lower() in ("", "nan", "benign", "normal", "none", "0")


class Layout:
    def __init__(self, header):
        self.h = [c.strip() for c in header]
        low = {c.lower(): i for i, c in enumerate(self.h)}
        text_idx = [low[t] for t in TEXT if t in low]
        self.split = min(text_idx) if text_idx else len(self.h)
        self.idx = {}
        for name in KEEP + LABELS:
            i = low.get(name.lower())
            if i is not None:
                self.idx[name] = i

    def get(self, row, name):
        i = self.idx.get(name)
        if i is None:
            return ""
        if len(row) == len(self.h) or i < self.split:
            return row[i]
        return row[i - len(self.h)]  # from the right


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="results/unraveled_scan")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    files = sorted(glob.glob(os.path.join(a.data, "**", "*.csv"), recursive=True))
    if not files:
        raise SystemExit(f"no CSV files under {a.data}")
    print(f"{len(files)} files")
    rows_out, totals, hosts = [], defaultdict(Counter), Counter()
    bad_samples, header_written = [], False
    att_f = open(os.path.join(a.out, "attack_flows.csv"), "w", newline="", encoding="utf-8")
    att = csv.writer(att_f)
    att.writerow(["file"] + KEEP + LABELS)
    n_att = 0
    by_stage = defaultdict(Counter)
    stage_files = defaultdict(set)
    for i, f in enumerate(files, 1):
        rel = os.path.relpath(f, a.data)
        day = rel.replace("\\", "/").split("/")[0]
        cnt = defaultdict(Counter)
        n = short = long_ = 0
        with open(f, newline="", encoding="utf-8", errors="replace") as fh:
            r = csv.reader(fh)
            try:
                header = next(r)
            except StopIteration:
                continue
            L = Layout(header)
            if not header_written:
                with open(os.path.join(a.out, "columns.txt"), "w", encoding="utf-8") as cf:
                    cf.write("\n".join(f"{k}: {c}" for k, c in enumerate(L.h)))
                    cf.write(f"\n\nfree-text split at column {L.split}\n")
                header_written = True
            for row in r:
                if len(row) < len(L.h):
                    short += 1
                    continue
                if len(row) > len(L.h):
                    long_ += 1
                    if len(bad_samples) < 6:
                        bad_samples.append((rel, len(row), row))
                n += 1
                lab = {k: L.get(row, k).strip() for k in LABELS}
                for k, v in lab.items():
                    cnt[k][v] += 1
                s, d = L.get(row, "src_ip"), L.get(row, "dst_ip")
                hosts[s] += 1
                hosts[d] += 1
                if not is_benign(lab["Stage"]):
                    att.writerow([rel] + [L.get(row, k) for k in KEEP] + [lab[k] for k in LABELS])
                    n_att += 1
                    by_stage[lab["Stage"]][(s, d)] += 1
                    stage_files[lab["Stage"]].add(day)
        for k, c in cnt.items():
            for v, m in c.items():
                rows_out.append((rel, k, v, m))
                totals[k][v] += m
        bad = sum(m for v, m in cnt["Stage"].items() if not is_benign(v))
        print(f"[{i}/{len(files)}] {rel}: {n} flows ({long_} long, {short} short skipped), {bad} non-benign")
    att_f.close()
    with open(os.path.join(a.out, "label_counts.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "label", "value", "flows"])
        w.writerows(rows_out)
    with open(os.path.join(a.out, "bad_rows.txt"), "w", encoding="utf-8") as fh:
        for rel, k, row in bad_samples:
            fh.write(f"{rel}: {k} fields\n")
            for j, v in enumerate(row):
                fh.write(f"  {j}: {v[:120]}\n")
            fh.write("\n")
    with open(os.path.join(a.out, "summary.txt"), "w", encoding="utf-8") as fh:
        for k in LABELS:
            fh.write(f"== {k}\n")
            for v, m in totals[k].most_common(40):
                fh.write(f"  {v}: {m}\n")
        fh.write(f"== attack flows saved: {n_att}\n")
        for st, c in by_stage.items():
            fh.write(f"\n== Stage {st}: {sum(c.values())} flows on days {sorted(stage_files[st])}\n")
            for (x, y), m in c.most_common(30):
                fh.write(f"  {x} -> {y}: {m}\n")
        fh.write("\n== most frequent addresses\n")
        for h, m in hosts.most_common(60):
            fh.write(f"  {h}: {m}\n")
    print(open(os.path.join(a.out, "summary.txt"), encoding="utf-8").read()[:5000])
    print(f"done; results in {a.out}")


if __name__ == "__main__":
    main()
