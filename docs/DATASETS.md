# Public dataset support

Network flows describe traffic between machines: bytes, packets and durations. Authentication logs describe people and
accounts. They share almost no fields, so Evidentia stores flows in their own tables, trains a separate model for each
flow dataset and refuses to run the investigation engines on them.

**Not yet verified on the real files.** The adapters were tested on fabricated rows in the same column layout
(`samples/*_format.csv`). Check the first real import: the Data Explorer shows rejected rows and the reason for each.

## Getting the data

- CIC-IDS2017: Canadian Institute for Cybersecurity, University of New Brunswick. Use the `MachineLearningCSV` files.
- UNSW-NB15: UNSW Canberra. The `training-set`/`testing-set` CSV files work, and so do the four large files without a header.

The upload limit is 50,000 rows and 25 MB, and most of these files are larger. Take a random sample first:

    cd backend
    python -m scripts.sample_csv /path/to/file.csv sample.csv --rows 30000

## Mapping

| Evidentia feature | CIC-IDS2017 column | UNSW-NB15 column |
|---|---|---|
| duration_s | Flow Duration (microseconds, converted) | dur |
| fwd_packets, bwd_packets | Total Fwd Packets, Total Backward Packets | spkts, dpkts |
| fwd_bytes, bwd_bytes | Total Length of Fwd/Bwd Packets | sbytes, dbytes |
| packets_per_s, bytes_per_s | recalculated | recalculated |
| fwd_mean_size, bwd_mean_size | recalculated | recalculated |
| dst_port_wellknown | Destination Port below 1024 | dsport below 1024, or -1 if absent |
| label (evaluation and training split only) | Label | label, attack_cat |

## Preprocessing

1. Rows with missing, negative or non-numeric core values are rejected with a reason.
2. Rates are recalculated, because CIC-IDS2017 contains `Infinity` and `NaN` for very short flows.
3. Exact duplicates are removed. Otherwise the same flow could be in training and test data.
4. Values are log-transformed, since flow sizes span many orders of magnitude.
5. Addresses, timestamps and row IDs are not features. The attacking machines are fixed in both datasets, so a model would
   memorise them.

Scores come from a stratified 70/30 split of the uploaded rows. A random split is optimistic for these datasets, because
flows of one attack session can land on both sides. For a paper, split by capture day (CIC) or use the official
partition (UNSW).


# LANL: real logins with known attacks

"Comprehensive, Multi-Source Cyber-Security Events" from Los Alamos National Laboratory covers 58 days of real Windows logins, plus a list of
logins made by a red team. It is public domain (CC0). Cite A. D. Kent, doi:10.17021/1179829.

1. Open https://csr.lanl.gov/data/cyber1/, fill in the form and download `auth.txt.gz` (7.2 GB) and `redteam.txt.gz` (5 KB). You may cancel the large
   download once about 1.5 GB have arrived.
2. Convert it: `.venv/bin/python -m scripts.prepare_lanl ~/Downloads/auth.txt.gz ~/Downloads/redteam.txt.gz ~/Downloads/lanl_small.csv`
3. Compare the engines: upload `lanl_small.csv` under **Detailed view, Data Explorer**, run both and open **Engine Comparison**.
4. Test the model: `.venv/bin/python -m scripts.lanl_experiment ~/Downloads/lanl_small.csv`

The converter keeps each combination of user, computers and result once per day, prefers users the red team touched and fills up with others, so attacks are far more common in the sample than in reality.
Precision is therefore flattering. LANL publishes neither the calendar date nor the hour its clock starts at, so after-hours and weekend signals are meaningless here.
"Normal" means "not listed as red team". Red-team logins from one computer on one day count as one incident, which is this project's definition, not LANL's.

The converter has been tested on made-up data in LANL's format, not yet on the real files. On that made-up data the shipped login model found none of the
attacks, which were ordinary successful logins from an unfamiliar computer. Expect weak results from it on the real files too. That is what step 4 measures.

## Finding stolen accounts (improved experiment)

A first run on days 1 to 9 gave the shipped login model 0 of 205 attack logins, because it had learned wrong passwords and denied files, while the red team
logged in successfully with stolen accounts. `app/movement` adds clues about how accounts move between computers, and generated logs with that kind of attack.

    .venv/bin/python -m scripts.lanl_features ~/Downloads/auth.txt.gz ~/Downloads/redteam.txt.gz ~/Downloads/lanl_dev.npz
    .venv/bin/python -m scripts.lanl_compare ~/Downloads/lanl_dev.npz

* Clues are computed over everyone in the log and look only at the past. Names of users and computers are never clues.
* Models are judged on days later than anything they learned from.
* Results are given as a daily list: the 3, 10 or 20 most suspicious computers.
* Days 10 and later are locked. After development, run both scripts once with `--final` (and `--days 30` for the first). A second final run is refused.
* The website does not use this model yet.
