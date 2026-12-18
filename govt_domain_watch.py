#!/usr/bin/env python3
"""
Govt Domain Watch
-----------------
domains.txt ke har domain ka expiry check karta hai (RDAP -> WHOIS -> DNS fallback)
aur expire / expiring-soon / not-registered domains ka alert Telegram par bhejta hai.

Env vars:
  TELEGRAM_BOT_TOKEN   (required)
  TELEGRAM_CHAT_ID     (required)
  WARN_DAYS            (optional, default 30)
  DOMAINS_URL          (optional, online text file jisme ek domain per line ho)
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import html
import json
import os
import socket
import sys
import time

import requests

STATE_FILE = "state.json"
DOMAINS_FILE = "domains.txt"
UA = {"User-Agent": "govt-domain-watch/1.0 (+github actions)"}
# In suffixes wale domains skip kiye jaate hain (env SKIP_SUFFIXES se badal sakte ho, comma separated)
SKIP_SUFFIXES = tuple(
    "." + x.strip().lstrip(".").lower()
    for x in os.getenv("SKIP_SUFFIXES", "gov.in,nic.in").split(",") if x.strip()
)
ALERT_STATUSES = {"EXPIRED", "EXPIRING", "PENDING_DELETE", "NOT_REGISTERED"}
BUCKETS = [1, 3, 7, 15, 30, 60, 90]


def now():
    return dt.datetime.now(dt.timezone.utc)


def parse_date(s):
    if not s:
        return None
    try:
        s = s.strip().replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
    except ValueError:
        try:
            d = dt.datetime.strptime(s[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def clean_domain(line):
    line = line.split("#")[0].strip().lower()
    for p in ("https://", "http://"):
        if line.startswith(p):
            line = line[len(p):]
    line = line.split("/")[0].strip()
    if line.startswith("www."):
        line = line[4:]
    return line


def load_domains(path=DOMAINS_FILE):
    out = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            out += [clean_domain(l) for l in f]
    url = os.getenv("DOMAINS_URL")
    if url:
        try:
            r = requests.get(url, headers=UA, timeout=30)
            r.raise_for_status()
            out += [clean_domain(l) for l in r.text.splitlines()]
        except Exception as e:
            print(f"[warn] DOMAINS_URL load failed: {e}")
    seen, uniq, skipped = set(), [], []
    for d in out:
        if not d or "." not in d or d in seen:
            continue
        seen.add(d)
        if ("." + d).endswith(SKIP_SUFFIXES):
            skipped.append(d)
            continue
        uniq.append(d)
    if skipped:
        print(f"Skipped {len(skipped)} domain(s) ({', '.join(SKIP_SUFFIXES)}): {', '.join(skipped)}")
    return uniq


def dns_resolves(domain):
    try:
        socket.getaddrinfo(domain, None)
        return True
    except socket.gaierror:
        return False


def rdap_lookup(domain):
    """returns (expiry|None, statuses[list], http_code)"""
    r = requests.get(f"https://rdap.org/domain/{domain}", headers=UA, timeout=25)
    if r.status_code != 200:
        return None, [], r.status_code
    data = r.json()
    expiry = None
    for ev in data.get("events", []):
        if ev.get("eventAction", "").lower() == "expiration":
            expiry = parse_date(ev.get("eventDate"))
    return expiry, [s.lower() for s in data.get("status", [])], 200


def whois_lookup(domain):
    """returns (expiry|None, statuses[list], not_found_bool)"""
    try:
        import whois  # python-whois
    except ImportError:
        return None, [], False
    try:
        w = whois.whois(domain)
    except Exception as e:
        msg = str(e).lower()
        return None, [], ("no match" in msg or "not found" in msg)
    exp = w.expiration_date
    if isinstance(exp, list):
        exp = min(exp) if exp else None
    if isinstance(exp, dt.datetime):
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=dt.timezone.utc)
    else:
        exp = None
    st = w.status
    st = [str(x).lower() for x in (st if isinstance(st, list) else [st] if st else [])]
    nf = not w.domain_name and not exp
    return exp, st, nf


def check_domain(domain, warn_days):
    res = {"domain": domain, "status": "UNKNOWN", "expiry": None, "days": None, "note": ""}
    expiry, statuses, code = None, [], None
    try:
        expiry, statuses, code = rdap_lookup(domain)
    except Exception as e:
        res["note"] = f"rdap error: {e}"

    not_found = code == 404
    if expiry is None:
        try:
            expiry, st2, nf2 = whois_lookup(domain)
            statuses += st2
            not_found = not_found or nf2
        except Exception as e:
            res["note"] += f" whois error: {e}"

    if any("pending delete" in s or "pendingdelete" in s.replace(" ", "") for s in statuses):
        res["status"] = "PENDING_DELETE"
        res["note"] = "Registry status: pending delete"
    if expiry:
        res["expiry"] = expiry.strftime("%Y-%m-%d")
        days = (expiry - now()).days
        res["days"] = days
        if res["status"] != "PENDING_DELETE":
            if days < 0:
                res["status"] = "EXPIRED"
            elif days <= warn_days:
                res["status"] = "EXPIRING"
            else:
                res["status"] = "OK"
    elif res["status"] != "PENDING_DELETE":
        if not_found and not dns_resolves(domain):
            res["status"] = "NOT_REGISTERED"
            res["note"] = "Registry me record nahi mila + DNS bhi resolve nahi ho raha (expire/drop ho sakta hai)"
        elif not dns_resolves(domain):
            res["status"] = "UNKNOWN"
            res["note"] = (res["note"] + " Expiry date registry se nahi mili, DNS resolve nahi ho raha").strip()
        else:
            res["status"] = "UNKNOWN"
            res["note"] = (res["note"] + " Expiry date publicly available nahi (restricted registry), site chal rahi hai").strip()
    return res


def bucket_key(r):
    if r["status"] == "EXPIRING":
        b = next((x for x in BUCKETS if r["days"] <= x), BUCKETS[-1])
        return f"EXPIRING:{b}"
    return r["status"]


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(state):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)


def send_telegram(text):
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat:
        raise RuntimeError("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID set nahi hain")
    chunks, cur = [], ""
    for line in text.split("\n"):
        if len(cur) + len(line) + 1 > 3800:
            chunks.append(cur)
            cur = ""
        cur += line + "\n"
    if cur.strip():
        chunks.append(cur)
    for c in chunks:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat, "text": c, "parse_mode": "HTML",
                  "disable_web_page_preview": "true"},
            timeout=30,
        )
        if r.status_code != 200:
            raise RuntimeError(f"Telegram error {r.status_code}: {r.text}")
        time.sleep(0.5)


ICON = {"EXPIRED": "🔴", "EXPIRING": "🟠", "PENDING_DELETE": "⚫", "NOT_REGISTERED": "🟣"}
LABEL = {"EXPIRED": "EXPIRED", "EXPIRING": "Expiring soon",
         "PENDING_DELETE": "Pending delete", "NOT_REGISTERED": "Not registered / dropped"}


def format_alert(results):
    lines = ["🚨 <b>Govt Domain Alert</b>", ""]
    for r in results:
        d = html.escape(r["domain"])
        lines.append(f"{ICON[r['status']]} <b>{d}</b> — {LABEL[r['status']]}")
        if r["expiry"]:
            tail = f"{abs(r['days'])} din pehle expire hua" if r["days"] < 0 else f"{r['days']} din baaki"
            lines.append(f"   Expiry: {r['expiry']} ({tail})")
        if r["note"]:
            lines.append(f"   {html.escape(r['note'])}")
    lines.append(f"\n🕒 {now().strftime('%Y-%m-%d %H:%M UTC')}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--warn-days", type=int, default=int(os.getenv("WARN_DAYS", "30")))
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true", help="Telegram par mat bhejo, sirf print karo")
    ap.add_argument("--test", action="store_true", help="Telegram test message bhejo aur exit")
    ap.add_argument("--summary", action="store_true", help="har run ke baad full summary bhi bhejo")
    args = ap.parse_args()

    if args.test:
        send_telegram("✅ <b>Govt Domain Watch</b> connected! Telegram setup sahi hai.")
        print("Test message sent.")
        return 0

    domains = load_domains()
    if not domains:
        print("domains.txt khali hai.")
        return 1
    print(f"Checking {len(domains)} domains (warn <= {args.warn_days} days)...")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for r in ex.map(lambda d: check_domain(d, args.warn_days), domains):
            print(f"  {r['domain']:35} {r['status']:15} {r['expiry'] or '-':12} {r['note']}")
            results.append(r)

    state = load_state()
    to_alert, new_state = [], {}
    for r in results:
        key = bucket_key(r)
        new_state[r["domain"]] = key
        if r["status"] in ALERT_STATUSES and state.get(r["domain"]) != key:
            to_alert.append(r)

    if to_alert:
        msg = format_alert(to_alert)
        if args.dry_run:
            print("\n[dry-run] Telegram message:\n" + msg)
        else:
            send_telegram(msg)
            print(f"Alert sent for {len(to_alert)} domain(s).")
    else:
        print("Koi naya alert nahi.")

    if args.summary and not args.dry_run:
        c = {}
        for r in results:
            c[r["status"]] = c.get(r["status"], 0) + 1
        send_telegram("📊 <b>Run summary</b>\n" + "\n".join(f"{k}: {v}" for k, v in sorted(c.items())))

    if not args.dry_run:
        save_state(new_state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
