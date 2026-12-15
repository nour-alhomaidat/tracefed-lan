# Troubleshooting

| Problem | Cause and fix |
| --- | --- |
| `python` is not found, or runs an old version (Windows) | Use the launcher: `py -3.13 -m venv .venv`, then activate the environment; inside it `python` is the right version. |
| `tracefed-run-all` (or another `tracefed-*` command) is not recognised on Windows, and pip warned that the scripts folder "is not on PATH" | Either run the module instead (`py -3.13 -m sim.run_all`, see the table in [Installation](installation.md)), or add the folder once in PowerShell: `$u = [Environment]::GetEnvironmentVariable('Path','User'); [Environment]::SetEnvironmentVariable('Path', "$u;$env:LOCALAPPDATA\Programs\Python\Python313\Scripts", 'User')`, then close and reopen the terminal. Inside a virtual environment this does not happen. |
| `pip install -e .` fails with "setup.py not found" or a build error | Update pip and setuptools first: `python -m pip install -U pip setuptools wheel`. |
| `ModuleNotFoundError: pandas` | Install the replay extra: `pip install -e ".[replay]"`. |
| The test about Flower is skipped | Expected without Flower; install `".[flower]"` to run it. |
| pytest reports `import file mismatch` | A second copy of the repository lies inside the current folder (for example an unzipped download). Move it out, or run `python -m pytest -q tests`. |
| `tracefed-get-data` prints `MISMATCH` | A download was interrupted. Delete that file and run the command again. |
| The CIC-IDS2017 replay finds no IP addresses | You downloaded `MachineLearningCSV`; use `GeneratedLabelledFlows` (TrafficLabelling). |
| Windows Firewall asks about Python during the live lab or the local demo | Allow it on private networks only. All traffic stays on 127.0.0.1. |
| The live lab shows no infections at all | Another program uses the ports; choose others with `--port 9900`. |
| `sim.mininet_topo` fails with an Open vSwitch error | Use the default `--switch lxbr`. |
| `sim.docker_lan` cannot create the network | 10.0.0.x is in use: add `--subnet 172.30.0.0/24`. |
| A long `tracefed-run-all` was interrupted | Run the same command again: finished steps are skipped. |
| My numbers differ slightly from the paper | Floating-point rounding differs between processors for hosts near a threshold; means and conclusions do not change (see [Reproducing the paper](reproducing.md)). |

Still stuck? Open an issue on GitHub with the command you ran, the full error message, your operating
system and the output of `python --version` and `pip list`.
