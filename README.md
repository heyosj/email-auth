# email-auth

tiny python cli that checks a domain’s email auth posture via **dns only**.

- spf: present? single record? final `all` (`~all`/`-all`)
- dmarc: present? `p=` policy, `pct`, `rua`
- mta-sts: `_mta-sts` txt (dns signal only)
- tls-rpt: `_smtp._tls` txt (`v=TLSRPTV1`, `rua`)
- dkim: verify specific selectors you pass (`v=DKIM1` + non-empty `p=`)

> baseline “pass”: **spf** present with `~all` or `-all` **and** **dmarc** policy is `quarantine` or `reject` at `pct=100`.

---

## install

```bash
# optional but recommended
python3 -m venv .venv && source .venv/bin/activate

python -m pip install -U pip dnspython
```

## usage

```bash
# basic
python email_auth_lite.py example.com

# check specific dkim selectors
python email_auth_lite.py example.com --dkim s1,s2
```

flags:

- `--dkim s1,s2` — selectors to check (no enumeration)
- `--strict` — placeholder for parity; no effect in this lite build

## example

```text
Email Auth for example.com
===============================

[SPF]
  - v=spf1 include:_spf.example.net ~all
  - all=~

[DMARC]
  - v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@reports.example.com
  - policy=reject; pct=100; rua=True

[MTA-STS]
  - present

[TLS-RPT]
  - present

[DKIM]
  - (pass --dkim s1,s2 to check selectors)

[Baseline]
  PASS: True
```

## notes & gotchas

- **dns-only.** no http fetch of the mta-sts policy file; this just confirms the dns signal.
- **no dkim guessing.** it only checks selectors you give it.
- **spf must be a single record.** multiple spf records are flagged.
- `+all` is unsafe; you’ll get a note to use `~all` or `-all`.
- dmarc `p=none` is monitor-only; not a pass. `pct<100` reduces enforcement.
- timeouts happen with public resolvers; re-run or try a different network.
- if you’re delegating policies to subdomains, run the exact domain you care about.

## roadmap (maybe)

- optional json output
- fetch/validate mta-sts policy
- helper for common dkim selector names
- quick alignment hints for dmarc

---
