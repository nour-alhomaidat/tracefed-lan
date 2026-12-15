# Running online (Google Colab)

The notebook [`notebooks/TraceFed_Colab.ipynb`](../notebooks/TraceFed_Colab.ipynb) runs the experiments in
the browser on a free Google Colab machine. Nothing is installed on your computer.

1. Open <https://colab.research.google.com>, then **File, Open notebook, GitHub**, and paste
   `https://github.com/nour-alhomaidat/tracefed-lan`. Select `notebooks/TraceFed_Colab.ipynb`.
   (Or download the notebook and use **File, Upload notebook**.)
2. **Runtime, Run all.**

The notebook:

1. clones this repository and installs it with `pip install -e ".[all]"`;
2. downloads the UNSW-NB15 partition from a public mirror;
3. runs the unit tests;
4. runs E0 (outbreak), E3 (poisoning) and E6 (quarantine threshold) with 5 seeds, about 3 minutes;
5. draws the outbreak curve and offers the results as a ZIP download;
6. optionally replays the full UNSW-NB15 capture (Section 5.6): about 590 MB of downloads and 5 minutes.

A free Colab session is reset after a period of inactivity; download the results before closing the tab.
Experiments that need hours (`tracefed-run-all`) are better run locally.

## Other online options

Any Linux machine with Python 3.10 or newer works the same way, for example a GitHub Codespace on this
repository (**Code, Codespaces, Create codespace**) followed by the commands of [Installation](installation.md).
