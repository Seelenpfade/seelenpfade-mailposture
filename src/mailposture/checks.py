"""Mailposture checks — DNS authentication, transport security, mailbox reachability.

Every check returns a `Check` dict. The shape is intentionally flat and JSON-stable
so reports can be diffed across runs and machines can consume them.
"""
from __future__ import annotations

import re
import smtplib
import socket
import ssl
from dataclasses import asdict, dataclass, field
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename
import requests

OK = "pass"
WARN = "warn"
FAIL = "fail"
INFO = "info"

DEFAULT_DKIM_SELECTORS = ("dkim", "default", "selector1", "selector2", "google", "k1", "mail", "mx")


@dataclass
class Check:
    name: str
    status: str
    summary: str
    value: Any = None
    advice: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


def _txt(name: str, timeout: float = 4.0) -> list[str]:
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
        return []
    out: list[str] = []
    for r in ans:
        parts = [p.decode() if isinstance(p, bytes) else p for p in r.strings]
        out.append("".join(parts))
    return out


def _addrs(name: str, timeout: float = 4.0) -> list[str]:
    out: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            for r in dns.resolver.resolve(name, rtype, lifetime=timeout):
                out.append(r.to_text())
        except dns.exception.DNSException:
            pass
    return out


def _mx(name: str, timeout: float = 4.0) -> list[tuple[int, str]]:
    try:
        ans = dns.resolver.resolve(name, "MX", lifetime=timeout)
    except dns.exception.DNSException:
        return []
    return sorted((r.preference, str(r.exchange).rstrip(".")) for r in ans)


def _reverse(ip: str, timeout: float = 4.0) -> str | None:
    try:
        ptr = dns.reversename.from_address(ip)
        ans = dns.resolver.resolve(ptr, "PTR", lifetime=timeout)
        return str(ans[0]).rstrip(".")
    except dns.exception.DNSException:
        return None


# --- Individual checks --------------------------------------------------------

def check_spf(domain: str) -> Check:
    records = [t for t in _txt(domain) if t.lower().startswith("v=spf1")]
    if not records:
        return Check("spf", FAIL, "no SPF record", advice="publish a v=spf1 TXT record on " + domain)
    if len(records) > 1:
        return Check("spf", FAIL, f"{len(records)} SPF records (must be exactly 1)", value=records,
                     advice="merge into a single TXT record — multiple SPF records make SPF permerror")
    rec = records[0]
    qualifier = rec.strip().split()[-1] if rec.strip().split() else ""
    advice = None
    status = OK
    if qualifier in ("?all", "~all"):
        status = WARN
        advice = f"use -all for strict policy (currently {qualifier})"
    elif qualifier != "-all" and not qualifier.endswith("all"):
        status = WARN
        advice = "SPF should end with -all or ~all"
    return Check("spf", status, f"single SPF record, ending {qualifier or '?'}", value=rec, advice=advice)


def check_dmarc(domain: str) -> Check:
    records = [t for t in _txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    if not records:
        return Check("dmarc", FAIL, "no DMARC record",
                     advice=f"publish v=DMARC1 TXT at _dmarc.{domain} with at least p=none and rua=mailto:postmaster@{domain}")
    rec = records[0]
    tags = dict(part.strip().split("=", 1) for part in rec.split(";") if "=" in part)
    policy = tags.get("p", "none").strip()
    rua = tags.get("rua", "").strip()
    aspf = tags.get("aspf", "r").strip()
    adkim = tags.get("adkim", "r").strip()
    pct = tags.get("pct", "100").strip()
    status = OK if policy in ("quarantine", "reject") else WARN
    summary = f"p={policy}, adkim={adkim}, aspf={aspf}, pct={pct}, rua={'set' if rua else 'absent'}"
    advice = None
    if not rua:
        status = WARN
        advice = f"set rua=mailto:postmaster@{domain} so receivers can send aggregate reports"
    elif policy == "none":
        advice = "tighten policy to p=quarantine or p=reject once reports look clean"
    return Check("dmarc", status, summary, value=rec, details={"tags": tags}, advice=advice)


def check_dkim(domain: str, selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> Check:
    found: dict[str, str] = {}
    for sel in selectors:
        records = [t for t in _txt(f"{sel}._domainkey.{domain}") if "p=" in t.lower() or "v=dkim" in t.lower()]
        if records:
            found[sel] = records[0]
    if not found:
        return Check("dkim", FAIL, f"no DKIM key found at common selectors ({', '.join(selectors)})",
                     advice="configure a DKIM key and verify the selector publishes a valid TXT record")
    selectors_str = ", ".join(found.keys())
    key_sizes = {}
    for sel, rec in found.items():
        m = re.search(r"p=([A-Za-z0-9+/=]+)", rec)
        key_sizes[sel] = len(m.group(1)) if m else 0
    weak = [s for s, sz in key_sizes.items() if 0 < sz < 200]
    status = OK if not weak else WARN
    return Check("dkim", status, f"selector(s) found: {selectors_str}", value=list(found.keys()),
                 details={"selectors": found, "key_lengths_b64": key_sizes},
                 advice="DKIM key looks short, consider 2048-bit RSA" if weak else None)


def check_mx(domain: str) -> Check:
    mx = _mx(domain)
    if not mx:
        return Check("mx", FAIL, "no MX records", advice="domain cannot receive mail — publish MX records")
    return Check("mx", OK, f"{len(mx)} MX record(s)", value=[f"{p} {h}" for p, h in mx])


def check_rdns(domain: str) -> Check:
    mx = _mx(domain)
    if not mx:
        return Check("rdns", INFO, "no MX, skipping rDNS check")
    results: dict[str, dict[str, Any]] = {}
    status = OK
    for _, host in mx:
        for ip in _addrs(host):
            ptr = _reverse(ip)
            match = ptr is not None and ptr.lower() == host.lower()
            results[ip] = {"ptr": ptr, "matches_mx": match}
            if not match:
                status = WARN
    advice = None
    if status == WARN:
        advice = "rDNS does not match the MX hostname — strict receivers (GMX, web.de) may penalize"
    return Check("rdns", status, f"{sum(1 for r in results.values() if r['matches_mx'])} / {len(results)} match",
                 value=results, advice=advice)


def check_mta_sts(domain: str) -> Check:
    txt = [t for t in _txt(f"_mta-sts.{domain}") if t.lower().startswith("v=stsv1")]
    if not txt:
        return Check("mta_sts", WARN, "no _mta-sts TXT record",
                     advice="publish _mta-sts.<domain> TXT with v=STSv1; id=<token> and serve a policy file")
    # fetch policy file
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        r = requests.get(url, timeout=8, allow_redirects=False)
    except requests.RequestException as e:
        return Check("mta_sts", FAIL, "TXT present but policy URL unreachable",
                     value={"txt": txt[0]}, details={"url": url, "error": str(e)},
                     advice="DNS announces MTA-STS but the policy file isn't served — strict receivers will see a broken sender")
    if r.status_code != 200:
        return Check("mta_sts", FAIL, f"policy URL returned HTTP {r.status_code}",
                     value={"txt": txt[0], "http_status": r.status_code},
                     details={"url": url, "body_sample": r.text[:200]},
                     advice="serve the policy at " + url + " over HTTPS with a valid cert")
    body = r.text
    parsed = {}
    for line in body.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parsed.setdefault(k.strip(), []).append(v.strip())
    mode = (parsed.get("mode") or [""])[0]
    status = OK
    advice = None
    if mode == "testing":
        status = WARN
        advice = "MTA-STS mode=testing has no enforcement — switch to mode=enforce once stable"
    elif mode != "enforce":
        status = FAIL
        advice = "MTA-STS policy is missing a valid mode (use enforce or testing)"
    return Check("mta_sts", status, f"policy served, mode={mode or 'unknown'}",
                 value={"txt": txt[0], "policy": parsed},
                 details={"url": url})


def check_tls_rpt(domain: str) -> Check:
    txt = [t for t in _txt(f"_smtp._tls.{domain}") if t.lower().startswith("v=tlsrptv1")]
    if not txt:
        return Check("tls_rpt", WARN, "no _smtp._tls TXT record",
                     advice=f"publish _smtp._tls.{domain} TXT with v=TLSRPTv1; rua=mailto:postmaster@{domain}")
    return Check("tls_rpt", OK, "TLS-RPT published", value=txt[0])


def check_bimi(domain: str) -> Check:
    txt = [t for t in _txt(f"default._bimi.{domain}") if t.lower().startswith("v=bimi1")]
    if not txt:
        return Check("bimi", INFO, "no BIMI record (optional)",
                     advice="optional: BIMI gives logo display at supporting receivers (requires DMARC p=quarantine/reject)")
    return Check("bimi", OK, "BIMI published", value=txt[0])


def _smtp_rcpt_probe(mx_host: str, local: str, domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Probe whether <local>@<domain> would accept mail.

    Uses an empty MAIL FROM (the RFC-compliant null-sender used for bounces) so the
    target's anti-spoofing checks on sender domains don't reject the probe before
    it can evaluate the recipient.
    """
    addr = f"{local}@{domain}"
    result: dict[str, Any] = {"address": addr, "mx": mx_host}
    try:
        with smtplib.SMTP(mx_host, 25, timeout=timeout) as s:
            ehlo_name = socket.getfqdn() or "mailposture.local"
            s.ehlo(ehlo_name)
            try:
                s.starttls(context=ssl.create_default_context())
                s.ehlo(ehlo_name)
            except smtplib.SMTPException:
                pass
            s.mail("")  # null sender — bypasses sender-domain checks
            code, msg = s.rcpt(addr)
            result["code"] = code
            result["message"] = msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)
            s.rset()
            try:
                s.quit()
            except smtplib.SMTPException:
                pass
    except (smtplib.SMTPException, OSError) as e:
        result["error"] = str(e)
    return result


def check_rfc_mailboxes(domain: str, locals: tuple[str, ...] = ("postmaster", "abuse", "hostmaster")) -> Check:
    mx = _mx(domain)
    if not mx:
        return Check("rfc_mailboxes", FAIL, "no MX, cannot probe mailboxes")
    mx_host = mx[0][1]
    results: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for local in locals:
        r = _smtp_rcpt_probe(mx_host, local, domain)
        results[local] = r
        if r.get("code") not in (250, 251):
            missing.append(local)
    if not missing:
        return Check("rfc_mailboxes", OK, "all RFC 2142 mailboxes accept mail", value=results)
    advice = (
        f"create mailbox or alias for: {', '.join(missing)}. "
        f"postmaster@ is mandatory by RFC 5321; abuse@ + hostmaster@ are RFC 2142. "
        f"DMARC aggregate reports going to postmaster@ will bounce if it doesn't exist."
    )
    return Check("rfc_mailboxes", FAIL, f"missing: {', '.join(missing)}", value=results, advice=advice)


# --- Orchestrator -------------------------------------------------------------

def run_all(domain: str, dkim_selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> dict[str, Any]:
    checks = [
        check_mx(domain),
        check_rdns(domain),
        check_spf(domain),
        check_dkim(domain, dkim_selectors),
        check_dmarc(domain),
        check_mta_sts(domain),
        check_tls_rpt(domain),
        check_bimi(domain),
        check_rfc_mailboxes(domain),
    ]
    summary = {"pass": 0, "warn": 0, "fail": 0, "info": 0}
    for c in checks:
        summary[c.status] = summary.get(c.status, 0) + 1
    return {
        "domain": domain,
        "checks": [asdict(c) for c in checks],
        "summary": summary,
    }
