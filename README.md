# SSH brute-force investigation

528 failed logins and one success. Did an attacker get in?

This project investigates password attacks in a real SSH server log, using a small Python tool with automated tests.

**[Read the incident report](REPORT.md)** (about 3 minutes)

## Result

- 11 attacking addresses crossed the alert threshold, and a 12th was guessing slowly.
- The one successful login was **probably legitimate**: its address had no failures and its account was never targeted.
- Two attackers were hidden in `message repeated 5 times` lines. Counting only ordinary failure lines gives each of them 1 failure instead of 6.

## Run it

Needs Python 3.10 or later. Nothing else to install.

```
python get_data.py
python analyser.py data/OpenSSH_2k.log --csv findings.csv
python -m unittest discover -s tests
```

## How it decides

| Priority | Meaning |
|---|---|
| HIGH | An address crossed the threshold, and a login from it succeeded after its first failure |
| REVIEW | A login succeeded after a failure, but below the threshold (often a typo) |
| MEDIUM | At least 5 failures within 10 minutes |
| LOW | At least 5 failures in total, but too slow for the threshold |

Change the threshold with `--threshold` and `--window`. A lower threshold catches slower attacks but flags more ordinary typos.

## Limitations

- It groups by address, so an attack spread thinly across many addresses can be missed.
- It reads password logins only, not SSH key logins.
- SSH logs leave out the year. Set it with `--year`. Logs that cross New Year are not handled.
- The threshold is a starting point and has not been tuned on a production network.

## Data

The log is the OpenSSH sample from [Loghub](https://github.com/logpai/loghub). It is downloaded from the source and not copied into this repository.

Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448). ISSRE, 2023.
