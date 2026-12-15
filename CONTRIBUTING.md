# Contributing

Thank you for your interest in TraceFed-LAN. Bug reports, questions and pull requests are welcome.

## Reporting a problem

Open an issue on GitHub with the command you ran, the full error message, your operating system, and
the output of `python --version` and `pip list`. See [docs/troubleshooting.md](docs/troubleshooting.md)
first.

## Proposing a change

1. Fork the repository and create a branch from `main` (for example `feature/my-change`).
2. Install the development environment: `pip install -e ".[all]"`.
3. Make the change, and add or update tests in `tests/`.
4. Run `python -m pytest -q`; every test must pass.
5. Open a pull request that explains what the change does and why.

## Rules that protect the published results

- Do not change the default parameters in `trustfed/config.py` or the behaviour of
  `trustfed/committee.run_round`; the paper's results depend on them. Add a new option instead, off by
  default.
- Do not overwrite files in `results/v3/`. Write new results to a new folder.
- Never commit datasets, `configs/` (private keys) or local paths.
- Report results honestly, including those that do not favour the scheme.

## Code of conduct

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
