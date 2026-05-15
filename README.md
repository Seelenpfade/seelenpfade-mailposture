# Seelenpfade Mailposture

**Measure a domain's email-sending posture — reproducible, diffable, AI-readable.**

A companion piece to [seelenpfade-ground-truth](https://github.com/Seelenpfade/seelenpfade-ground-truth):
ground-truth verifies AI *output*; mailposture verifies *operational reality*. Both produce
JSON that an agent can read, diff, and act on — no humans in the verification loop.

## Why

Deliverability problems ("my mail landed in spam") are mostly a posture problem: DNS
records that don't exist, mailboxes that aren't reachable, MTA-STS that's half-deployed.
Strict receivers (GMX, web.de, MS365, Gmail) silently penalize sloppy senders. The
operator can't see what's wrong from inside their own inbox.

Mailposture probes the domain from outside the way a strict receiver would and emits
a small JSON report:

```
mailposture report for example.com

  [✓] mx             1 MX record(s)
  [✓] rdns           2 / 2 match
  [✓] spf            single SPF record, ending -all
  [✓] dkim           selector(s) found: dkim
  [✓] dmarc          p=quarantine, adkim=s, aspf=s, pct=100, rua=set
  [!] mta_sts        no _mta-sts TXT record
        → publish _mta-sts.<domain> TXT with v=STSv1; id=<token> and serve a policy file
  [!] tls_rpt        no _smtp._tls TXT record
        → publish _smtp._tls.example.com TXT with v=TLSRPTv1; rua=mailto:postmaster@example.com
  [✗] rfc_mailboxes  missing: postmaster, abuse, hostmaster
        → create mailbox or alias for: postmaster, abuse, hostmaster ...

  totals: pass=5 warn=2 fail=1 info=1
```

## What it checks

| Check | What | Why it matters |
|---|---|---|
| `mx`            | MX records exist | required to receive mail |
| `rdns`          | PTR for each MX A/AAAA matches the MX hostname | strict receivers (GMX/web.de) penalize mismatch |
| `spf`           | exactly one `v=spf1` record, ending `-all` / `~all` | multiple SPF records = permerror |
| `dkim`          | TXT key present at common selectors | mandatory at GMX, Microsoft, Gmail bulk thresholds |
| `dmarc`         | `_dmarc` record, policy, alignment, rua= present | aligns SPF/DKIM, enables aggregate reporting |
| `mta_sts`       | `_mta-sts` TXT *and* policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt` | half-deployed MTA-STS is worse than none |
| `tls_rpt`       | `_smtp._tls` TXT with `rua=` | receivers report TLS errors back to you |
| `bimi`          | `default._bimi` TXT (optional) | logo display at supporting receivers |
| `rfc_mailboxes` | `postmaster@`, `abuse@`, `hostmaster@` accept mail | RFC 5321 / RFC 2142 — DMARC reports bounce if `postmaster@` is missing |

The probe is read-only: DNS queries, an HTTPS GET for the MTA-STS policy, and an
SMTP `RCPT TO` probe (no `DATA`, no actual delivery) for each RFC 2142 mailbox.

## Install

```bash
pip install -e .
```

## Use

```bash
# human report
mailposture check example.com

# JSON for diffing
mailposture check example.com --format json --out baseline.json

# probe extra DKIM selectors
mailposture check example.com --selectors dkim,mail,google,selector1

# diff two saved reports
mailposture diff baseline.json after.json
```

Exit codes: `0` if no failures, `2` if one or more checks failed, `1` on runtime error.

## AI-native pattern

Same idea as seelenpfade-ground-truth:

1. **Human** decides the policy ("we want MTA-STS in enforce mode").
2. **AI** runs `mailposture check` before and after changes, compares JSON.
3. **AI** acts on the `advice` field — each failing check has a concrete recommendation.
4. **Human** sees the diff, not the raw probes.

The JSON is intentionally flat and stable so an LLM or agent can read it without
parsing tricks. Each check carries `status`, `summary`, `value`, and `advice`.

## License

Apache-2.0. See [LICENSE](LICENSE).
