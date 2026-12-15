# Installation

TraceFed-LAN is a pure-Python library. It needs Python 3.10 or newer and runs on Windows, Linux and
macOS. The paper's results were produced with Python 3.13 on Windows 11.

## 1. Get the code

```bash
git clone https://github.com/nour-alhomaidat/tracefed-lan.git
cd tracefed-lan
```

Without git, download the repository as a ZIP from GitHub (Code, Download ZIP) and unzip it.

## 2. Create an isolated Python environment

Either with `venv`, which comes with Python:

```bash
python -m venv .venv
source .venv/bin/activate        # Linux and macOS
.venv\Scripts\activate           # Windows (PowerShell or cmd)
```

or with conda:

```bash
conda create -n tracefed python=3.13
conda activate tracefed
```

On Windows, if several Python versions are installed, `py -3.13 -m venv .venv` selects one.

## 3. Install the library

| Command | Installs |
| --- | --- |
| `pip install .` | the library (`trustfed`, `sim`) with NumPy and cryptography, and the command-line tools |
| `pip install -e .` | the same in editable mode: changes to the code take effect without reinstalling |
| `pip install -e ".[replay]"` | adds pandas, needed by the replays of the full UNSW-NB15, CIDDS-001 and CIC-IDS2017 captures |
| `pip install -e ".[flower]"` | adds Flower, needed only by `trustfed/flower_strategy.py` |
| `pip install -e ".[dev]"` | adds pytest |
| `pip install -e ".[all]"` | everything above and matplotlib |

To install the exact package versions that produced the paper's results, use
`pip install -r requirements-lock.txt` before `pip install -e . --no-deps`, if that file is present.

Installing directly from GitHub, without cloning, also works:

```bash
pip install "tracefed-lan[all] @ git+https://github.com/nour-alhomaidat/tracefed-lan.git"
```

## 4. Check the installation

```bash
python -c "import trustfed; print(trustfed.__version__)"
python -m pytest -q
```

The tests should report `30 passed, 1 skipped` (the skipped test needs Flower) or `31 passed` with
`[all]`. The command-line tools are now on your path:

| Tool | Same as | Purpose |
| --- | --- | --- |
| `tracefed-get-data` | `python -m sim.get_data` | download and verify UNSW-NB15 |
| `tracefed-outbreak` | `python -m sim.unsw_outbreak` | outbreak experiments on UNSW-NB15 flows |
| `tracefed-run-all` | `python -m sim.run_all` | every experiment of the paper |
| `tracefed-live-lab` | `python -m sim.live_lab` | the live lab with real agents (E12) |
| `tracefed-local-demo` | `python -m sim.local_demo` | N real agents on this machine |
| `tracefed-enroll` | `python -m trustfed.enroll` | keys and per-host configuration files |
| `tracefed-agent` | `python -m trustfed.agent` | the agent run on every host |

Every tool accepts `--help`.

## Optional system tools

- **Mininet** (Linux, or WSL2 on Windows) for the emulated LAN: `sudo apt install mininet bridge-utils iputils-ping nftables`.
- **Docker** (Docker Desktop on Windows and macOS) for the container LAN.

Neither is needed for the experiments of the paper, which run in plain Python.
