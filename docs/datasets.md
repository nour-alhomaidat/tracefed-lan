# Datasets

All datasets are public. None is stored in this repository. The scripts expect them under `dataset/`
in the repository folder; every script also accepts another location through `--data`.

```text
dataset/
├── unsw/                 UNSW-NB15 training and testing partition (CSV)
├── unsw_full/            UNSW-NB15 full capture: UNSW-NB15_1.csv ... UNSW-NB15_4.csv
├── CIDDS-001/            CIDDS-001, with traffic/OpenStack/CIDDS-001-internal-week1.csv ... week4.csv
└── TrafficLabelling_/    CIC-IDS2017 GeneratedLabelledFlows (TrafficLabelling) CSVs
```

| Dataset | Used for (paper section) | Size | How to get it |
| --- | --- | --- | --- |
| UNSW-NB15 partition | outbreak experiments E0-E13, tuning (5.5) | ~10 MB | automatic, see below |
| UNSW-NB15 full capture | replay with real IPs and timing (5.6) | ~590 MB | automatic, see below |
| CIDDS-001 | internal attackers (5.7) and worm on a real contact graph (5.9) | ~1 GB unzipped | manual download |
| CIC-IDS2017 | replay discussed in Section 6 and supplement S3 | ~1 GB unzipped | manual download |

## UNSW-NB15 (automatic)

```bash
tracefed-get-data --full-dir dataset/unsw_full --partition-dir dataset/unsw
```

This downloads both parts from public mirrors and checks every file of the full capture against its
SHA-256 (each line ends with `OK`; `MISMATCH` means a corrupted download: delete the file and run the
command again). Official page: <https://research.unsw.edu.au/projects/unsw-nb15-dataset>.

Only the partition, for the outbreak experiments:

```bash
git clone --depth 1 https://github.com/InitRoot/UNSW_NB15
unzip UNSW_NB15/UNSW_NB15.zip -d dataset/unsw          # Windows: Expand-Archive UNSW_NB15\UNSW_NB15.zip dataset\unsw
```

## CIDDS-001 (manual)

1. Download `CIDDS-001.zip` from <https://www.hs-coburg.de/cidds> (Ring et al., 2017).
2. Unzip it into `dataset/CIDDS-001`, so that the file
   `dataset/CIDDS-001/traffic/OpenStack/CIDDS-001-internal-week1.csv` exists.
3. Check it: `python -m sim.cidds_replay --data dataset/CIDDS-001 --inspect`.

## CIC-IDS2017 (manual)

1. Download `GeneratedLabelledFlows.zip` (also called TrafficLabelling) from
   <https://www.unb.ca/cic/datasets/ids-2017.html>. The `MachineLearningCSV` files do **not** work:
   they have no IP addresses.
2. Unzip it into `dataset/TrafficLabelling_` (any folder depth works: every `*.csv` inside is read).
3. Check it: `python -m sim.cic_replay --data dataset/TrafficLabelling_ --inspect`.

## Other captures examined in the paper

- Unraveled (DAPT2021), scanned with `sim/unraveled_scan.py` to show that it holds no lateral propagation (5.6).
- LANL comprehensive cyber-security events, discussed but not replayed (5.6).

## Licences of the data

Each dataset is distributed by its authors under their own terms; cite the original paper when you use
it (references [22], [23] and [33] of the paper).
