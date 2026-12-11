# Fixtures: siem_login_from_unknown_source

Rows of `logs.auditd` (`USER_START` records), one JSON object per line. All synthetic.

| File | Expect | What it is |
|---|---|---|
| `fires/unknown_address.jsonl` | fire | SSH session from an address not on the allowlist |
| `fires/unknown_ipv6.jsonl` | fire | Same, over IPv6 |
| `quiet/allowlisted_mac.jsonl` | quiet | SSH session from the allowlisted address |
| `quiet/local_cron.jsonl` | quiet | cron opening a session: no peer address (`addr=?`) |
| `quiet/sudo_on_terminal.jsonl` | quiet | sudo on an open terminal: no peer address |
| `allowlist.jsonl` | | Loaded into `lab.ssh_source_allowlist` for every case. `192.0.2.10` stands in for the Mac |
