# Incident report: SSH password attacks on LabSZ

| | |
|---|---|
| **Verdict** | Password attacks confirmed. No evidence that any of them succeeded. |
| **Severity** | Medium |
| **Host** | `LabSZ`, an OpenSSH server |
| **Period** | 10 December, 06:55:46 to 11:04:45 (year and time zone not recorded in the log) |
| **ATT&CK** | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Source** | Public Loghub research dataset, not a live incident |

## Summary

In about four hours, the server recorded 528 failed password logins from 23 addresses. Eleven addresses crossed the alert threshold of 5 failures in 10 minutes. A twelfth guessed slowly enough to stay below it.

One login succeeded. It came from a different address, for an account that was never targeted, so it is probably legitimate. The account owner should confirm it.

## Was the successful login a break-in?

| Time | Event |
|---|---|
| 09:32:20 | Password accepted for `fztu` from `119.137.x.x`, session opened |
| 09:45:06 | User disconnected, session closed after 12 min 46 s |

**Evidence against a break-in**
- The address has no failed logins in this log.
- No address tried and failed to log in as `fztu`.
- The session ended with a normal user disconnect.

**What the log cannot show**
- Whether the password had been stolen elsewhere. That would look the same here.
- What the user did during the session.
- Whether this address is normal for this user.

**Assessment:** probably legitimate, unconfirmed.

## Main attack sources

| Address | Failures | Usernames | Active | Notes |
|---|---:|---:|---|---|
| 183.62.140.253 | 286 | 10 | 10:54:29 to 11:04:43 | 54% of all failures, 276 of them against `root` |
| 187.141.143.180 | 80 | 28 | 09:12:48 to 09:20:02 | Widest range of usernames |
| 103.99.0.122 | 46 | 19 | 09:11:21 to 11:04:45 | Returned later; includes the last line of the log |
| 112.95.230.3 | 26 | 3 | 07:27:52 to 07:28:51 | Short burst |
| 5.188.10.180 | 18 | 7 | 08:24:35 to 08:26:24 | Mostly `admin` |

`root` was the target of 378 of the 528 failures (72%). The analyser lists all 12 addresses.

## Recommended actions

1. **Confirm the `fztu` login** with the account owner. If they do not recognise it, end active sessions, reset the password and escalate.
2. **Get the logs after 11:04:45.** Two sources were active in the last seconds, so the attack may have continued.
3. **Block the 12 addresses** for now. Attackers change address, so this is only a short-term step.
4. **Turn off password login** and use SSH keys. Turn off direct `root` login.
5. **Limit who can reach SSH** with a VPN or allowlist, and rate-limit repeated failures.

## Limitations

- This is a 2,000-line sample, so earlier or later activity is not visible.
- The log does not record passwords, so guessing cannot be told apart from password spraying or stolen credentials.
- An IP address does not identify a person, and several addresses may belong to one attacker.
