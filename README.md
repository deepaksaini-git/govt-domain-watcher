# Govt Domain Watch

Govt websites ke domains monitor karta hai. Koi domain **expire**, **expiring soon**, **pending delete** ya **not registered** ho to turant **Telegram** par alert bhejta hai. GitHub Actions par free, roz automatic chalta hai.

## Setup (5 minute)

1. **Bot banao**: Telegram me `@BotFather` -> `/newbot` -> token copy karo.
2. **Chat ID**: apne bot ko `/start` bhejo, fir browser me kholo
   `https://api.telegram.org/bot<TOKEN>/getUpdates` -> `"chat":{"id": ...}` copy karo.
   (Group/channel me bot ko add karke bhi chalega.)
3. Is repo ko GitHub par push karo.
4. Repo -> **Settings -> Secrets and variables -> Actions** me add karo:
   - `TELEGRAM_BOT_TOKEN`
   - `TELEGRAM_CHAT_ID`
5. `domains.txt` me apne domains likho.
6. **Actions** tab -> *Govt Domain Watch* -> **Run workflow**. Bas.

## Local chalana
```bash
pip install -r requirements.txt
export TELEGRAM_BOT_TOKEN=xxx TELEGRAM_CHAT_ID=yyy
python govt_domain_watch.py --test        # Telegram connection test
python govt_domain_watch.py --dry-run     # sirf print
python govt_domain_watch.py              # real run
```

Options: `--warn-days 45`, `--summary`, `--workers 8`.
Online list se domains lene ke liye env `DOMAINS_URL` (ek domain per line wali text file).

## Kaise kaam karta hai
RDAP (rdap.org) -> WHOIS -> DNS fallback. Same alert dubara nahi aata (`state.json`), sirf status badalne par ya expiry 90/60/30/15/7/3/1 din ke nazdeek aane par.

## Important limitation
Kuch registries (jaise `gov.in` / `nic.in` ke andar ke subdomains) public expiry date nahi dete. Aise domains `UNKNOWN` dikhte hain, aur alert tabhi aata hai jab domain registry se gayab ho + DNS fail ho (`NOT_REGISTERED`). `.com/.org/.in` jaise normal domains ka expiry date properly milta hai.
