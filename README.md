# authelia-sso-spray-detection

Deploy [Authelia](https://www.authelia.com/) as an LDAP-backed SSO / 2FA server, then
detect a password-spray against its single-factor portal — and the credential-stuffing
success that lands in the middle of it — with Wazuh.

The point isn't that Authelia can be brute-forced. It's the policy nuance: when an app
sits behind a `one_factor` rule, a single valid directory password (no MFA) is already a
real session. So a spray that hits *any* one user is an access event, not just noise — and
the detection has to tell "someone is guessing" apart from "someone guessed right."

## Pieces

| File | What it is |
|------|------------|
| `up.sh` | Idempotent rootless-Podman bring-up. Generates config from env + persisted random secrets, `--replace`s the container so a re-run lands on current config. LDAP bind password comes from `AUTHELIA_LDAP_PW` (never stored in the repo). |
| `spray.py` | The attack. Sprays one password across directory users from one source IP (tagged via `X-Forwarded-For`), tripping Authelia's per-user regulation ban; `stuffing` adds one valid login from the same source; `benign` is a single clean login (the negative control). |
| `authelia_forward.py` | Reads Authelia's own SQLite `authentication_logs` table (the data its regulation engine uses — successes, failures and the `banned` flag) and ships each new row to Wazuh as paced syslog/UDP. No password, cookie or token leaves the host. |
| `wazuh/authelia_decoder.xml` | Decodes the `src/event/path/remote/from` feed. |
| `wazuh/authelia_rules.xml` | The detection: failed login → spray → ban → stuffing success. |
| `test_forward.py` | Unit tests for the forwarder's event classification and field sanitising. |

## The detection chain

| Rule | Level | Fires on |
|------|-------|----------|
| failed 1FA | 5 | one wrong password |
| **password spray** | 10 | ≥5 failed 1FA from one source in 120s (`same_srcip` frequency) |
| **regulation ban** | 10 | Authelia locks a user out (its own anti-bruteforce) |
| **credential-stuffing success** | 12 | a *successful* 1FA from a source that was just failing repeatedly |

The last one is the money rule. A success on its own is level 3 — ordinary. The same
success from an IP that just sprayed five accounts is the credential-stuffing hit, and the
`same_srcip` correlation is what separates it from a user who simply fat-fingered a login.

## Why read the database, not the log

Authelia's text log records failures at `error` but doesn't log a successful 1FA at
`info`. The `authentication_logs` table records both, plus the `banned` flag and client IP
— so it's the honest source for "who got in." Reading it read-only by autoincrement id
means every attempt ships exactly once and a restart resumes cleanly.

## Run it

```sh
export AUTHELIA_LDAP_PW='your-directory-bind-password'
./up.sh                                   # Authelia on 127.0.0.1:18095

export WAZUH_SYSLOG=10.0.0.20:514
python3 authelia_forward.py &             # ship auth events to Wazuh

# install the decoder + rules on the manager, then:
export AUTHELIA_VALID_PW='a-known-user-password'
python3 spray.py stuffing 10.66.66.66     # spray + a stuffing success -> rules 100964 & 100966
python3 spray.py benign  10.0.0.9         # negative control -> only the level-3 success rule
```

Rule IDs in `authelia_rules.xml` are examples — move them to a free range on your manager.

## Notes

- `config/` and `state/` are runtime (the SQLite store, generated secrets, the ship
  position) and are git-ignored. Nothing secret is tracked.
- Authelia is run with host networking so it reaches a loopback LDAP and the forwarder can
  read the store; adjust for your own topology.
