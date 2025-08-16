#!/usr/bin/env python3
from __future__ import annotations
import argparse
import re
import sys
from typing import List, Optional, Tuple, Dict

try:
    import dns.resolver, dns.exception
except Exception:
    print("[!] Please install dnspython: pip install dnspython", file=sys.stderr)
    raise

RESOLVER = dns.resolver.Resolver(configure=True)
RESOLVER.timeout = 3.0
RESOLVER.lifetime = 5.0

# ------------------------------- utils

def get_txt(name: str) -> Tuple[List[str], Optional[int]]:
    try:
        ans = RESOLVER.resolve(name, 'TXT')
        vals = []
        for r in ans:
            try:
                vals.append(b"".join(r.strings).decode('utf-8', 'replace'))
            except Exception:
                vals.append(r.to_text().strip('"'))
        ttl = getattr(ans.rrset, 'ttl', None)
        return vals, ttl
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return [], None


def tag_parse(txt: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in [p.strip() for p in txt.split(';') if p.strip()]:
        if '=' in part:
            k, v = part.split('=', 1)
            out[k.strip().lower()] = v.strip()
    return out


def normalize_domain(d: str) -> str:
    d = d.strip().lower().rstrip('.')
    return d[4:] if d.startswith('www.') else d

# ------------------------------- checks

def check_spf(domain: str) -> Dict:
    txts, ttl = get_txt(domain)
    spfs = [t for t in txts if t.lower().startswith('v=spf1')]
    res = {
        'present': bool(spfs),
        'ttl': ttl,
        'record': spfs[0] if spfs else None,
        'multiple': len(spfs) > 1,
        'all': None,
        'notes': []
    }
    if not spfs:
        return res
    rec = spfs[0]
    m = re.search(r'([~\-\+\?])?all(\s|$)', rec, flags=re.I)
    res['all'] = (m.group(1) or '+') if m else None
    if res['multiple']:
        res['notes'].append('Multiple SPF records found; should be one.')
    if res['all'] == '+':
        res['notes'].append("SPF ends with +all (unsafe). Use ~all or -all.")
    return res


def check_dkim(domain: str, selectors: List[str]) -> List[Dict]:
    results: List[Dict] = []
    for s in selectors:
        name = f"{s}._domainkey.{domain}"
        txts, ttl = get_txt(name)
        rec = next((t for t in txts if 'p=' in t and ('v=DKIM1' in t or 'k=' in t)), None)
        ok = False
        note = ''
        if rec:
            tags = tag_parse(rec)
            p = tags.get('p', '')
            v = (tags.get('v', 'DKIM1')).upper()
            ok = v == 'DKIM1' and p.strip() != ''
            if not ok:
                note = 'Empty p= (revoked) or missing v=DKIM1.'
        else:
            note = 'No DKIM TXT found for selector.'
        results.append({'selector': s, 'present': ok, 'ttl': ttl, 'record': rec, 'note': note})
    return results


def check_dmarc(domain: str) -> Dict:
    name = f"_dmarc.{domain}"
    txts, ttl = get_txt(name)
    rec = next((t for t in txts if t.lower().startswith('v=dmarc1')), None)
    res = {'present': bool(rec), 'ttl': ttl, 'record': rec, 'policy': None, 'pct': None, 'rua': False, 'notes': []}
    if not rec:
        return res
    tags = tag_parse(rec)
    p = (tags.get('p') or '').lower()
    pct = tags.get('pct', '100')
    try:
        pct_i = int(pct)
    except ValueError:
        pct_i = None
    rua = 'rua' in tags and tags['rua'].strip() != ''
    res.update({'policy': p or None, 'pct': pct_i, 'rua': rua})
    if p not in ('none', 'quarantine', 'reject'):
        res['notes'].append("Unrecognized p= value")
    if p == 'none':
        res['notes'].append("Policy p=none (monitor-only)")
    if p in ('quarantine','reject') and (pct_i is not None and pct_i < 100):
        res['notes'].append('pct<100 reduces enforcement')
    if not rua:
        res['notes'].append('No rua aggregate reporting configured')
    return res


def check_mta_sts(domain: str) -> Dict:
    name = f"_mta-sts.{domain}"
    txts, ttl = get_txt(name)
    rec = next((t for t in txts if t.lower().startswith('v=stsv1')), None)
    ok = bool(rec)
    note = '' if ok else 'No _mta-sts TXT found'
    return {'present': ok, 'ttl': ttl, 'record': rec, 'note': note}


def check_tls_rpt(domain: str) -> Dict:
    name = f"_smtp._tls.{domain}"
    txts, ttl = get_txt(name)
    rec = next((t for t in txts if t.lower().startswith('v=tlsrptv1')), None)
    ok = False
    note = ''
    rua = False
    if rec:
        tags = tag_parse(rec)
        ok = (tags.get('v','').upper() == 'TLSRPTV1')
        rua = 'rua' in tags and tags['rua'].strip() != ''
        if not rua:
            note = 'No rua in TLS-RPT record'
    else:
        note = 'No _smtp._tls TXT found'
    return {'present': ok, 'ttl': ttl, 'record': rec, 'rua': rua, 'note': note}

# ------------------------------- verdict

def baseline(spf: Dict, dmarc: Dict, strict: bool) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    spf_ok = spf.get('present') and spf.get('all') in ('~','-')
    if not spf.get('present'):
        reasons.append('SPF missing')
    elif spf.get('all') not in ('~','-'):
        reasons.append("SPF should end with ~all or -all")

    dmarc_ok = dmarc.get('present') and dmarc.get('policy') in ('quarantine','reject') and (dmarc.get('pct') or 100) >= 100
    if not dmarc.get('present'):
        reasons.append('DMARC missing')
    elif dmarc.get('policy') not in ('quarantine','reject'):
        reasons.append('DMARC not enforcing (p=quarantine or p=reject)')

    ok = spf_ok and dmarc_ok
    return ok, reasons

# ------------------------------- main

def main():
    ap = argparse.ArgumentParser(description='Quick email auth DNS check (lite)')
    ap.add_argument('domain', help='Domain to check (e.g., example.com or www.example.com)')
    ap.add_argument('--dkim', help='Comma-separated DKIM selectors to test (e.g., s1,s2)', default='')
    ap.add_argument('--strict', action='store_true', help='No effect in LITE (kept for interface parity)')
    args = ap.parse_args()

    domain = normalize_domain(args.domain)
    if domain != args.domain:
        print(f"(Normalized {args.domain} -> {domain})")

    dkim_selectors = [s.strip() for s in args.dkim.split(',') if s.strip()]

    spf = check_spf(domain)
    dmarc = check_dmarc(domain)
    mta_sts = check_mta_sts(domain)
    tlsrpt = check_tls_rpt(domain)
    dkim = check_dkim(domain, dkim_selectors) if dkim_selectors else []

    print(f"\nEmail Auth LITE for {domain}\n{'='*(18+len(domain))}")

    print("\n[SPF]")
    if not spf['present']:
        print("  - missing")
    else:
        print(f"  - {spf['record']}")
        print(f"  - all={spf['all']}")
        for n in spf['notes']:
            print(f"    ! {n}")

    print("\n[DMARC]")
    if not dmarc['present']:
        print("  - missing")
    else:
        print(f"  - {dmarc['record']}")
        print(f"  - policy={dmarc['policy']}; pct={dmarc['pct']}; rua={dmarc['rua']}")
        for n in dmarc['notes']:
            print(f"    ! {n}")

    print("\n[MTA-STS]")
    print("  - present" if mta_sts['present'] else f"  - missing ({mta_sts['note']})")

    print("\n[TLS-RPT]")
    print("  - present" if tlsrpt['present'] else f"  - missing ({tlsrpt['note']})")

    if dkim_selectors:
        print("\n[DKIM]")
        for r in dkim:
            print(f"  - {r['selector']}: {'FOUND' if r['present'] else 'missing'}")
            if r['record'] and not r['present']:
                print(f"    ! {r['record']}")
            if r['note']:
                print(f"    ! {r['note']}")
    else:
        print("\n[DKIM]")
        print("  - (pass --dkim s1,s2 to check selectors)")

    ok, reasons = baseline(spf, dmarc, strict=args.strict)
    print("\n[Baseline]")
    print(f"  PASS: {ok}")
    for r in reasons:
        print(f"   - {r}")
    print()

if __name__ == '__main__':
    main()
