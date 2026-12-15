# TraceFed-LAN documentation

This folder explains how to go from a fresh computer to every result of the paper.

| Guide | What it covers |
| --- | --- |
| [Installation](installation.md) | Python versions, virtual environments (venv or conda), installing the library and its extras, checking the installation |
| [Datasets](datasets.md) | Where each dataset comes from, how to download and verify it, and the folder layout the scripts expect |
| [Quick start](quickstart.md) | Five commands that show the scheme working in a few minutes, with synthetic and real flows |
| [Running online (Google Colab)](online.md) | Running the experiments in the browser, without installing anything |
| [Reproducing the paper](reproducing.md) | `tracefed-run-all`, each step, its runtime, and the table or figure of the paper it produces |
| [Real agents](real_agents.md) | Agents on one machine, the live lab (E12), Mininet, Docker and Windows virtual machines |
| [Architecture](architecture.md) | The modules of the library and where each equation of the paper is implemented |
| [Troubleshooting](troubleshooting.md) | Common problems on Windows, Linux and macOS, and how to solve them |

## The short version

```bash
git clone https://github.com/nour-alhomaidat/tracefed-lan.git
cd tracefed-lan
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[all]"
python -m pytest -q                                     # 30 passed, 1 skipped without Flower
tracefed-get-data --full-dir dataset/unsw_full --partition-dir dataset/unsw
tracefed-outbreak --data dataset/unsw --seeds 5 --out results/quick
```

The last command runs the main outbreak experiment (E0) with five seeds in a few minutes. The numbers of
the paper come from `tracefed-run-all`, described in [Reproducing the paper](reproducing.md).
