#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_safe_sub.py — hardened public subscription mirror (efi-erfan/net-backup)

Fetches public free v2ray config lists, throws out every config that is
insecure or broken by strict rules, deduplicates, and writes clean outputs:

    safe-iran.txt / safe-iran-b64.txt     (0xRadikal/iran + xsparvin)
    safe-global.txt / safe-global-b64.txt (0xRadikal/secure, capped)
    stats.json                            (what was kept/dropped and why)
    README.md                             (Persian usage page)

Hardening rules (any one -> config dropped):
  * explicit weak-TLS switches: allowInsecure=1|true, insecure=1|true,
    verify=0 (also in VMess JSON: "insecure"/"allowInsecure" truthy)
  * VLESS / Trojan without security=tls or security=reality
  * Reality without pbk (public key) or without sni
  * TLS without an SNI (or host) to validate against
  * VMess whose "tls" is not "tls" (no plaintext VMess)
  * Shadowsocks that is not an AEAD cipher (rc4, des, bf-cfb, none, table,
    plain old stream ciphers ...)
  * loopback / private / placeholder hosts (127.0.0.1, localhost, 10.x,
    192.168.x, 0.0.0.0, example.com ...)
  * malformed lines, unsupported protocols
  * duplicates by (protocol, host, port, path/sni)

Usage:
    python3 build_safe_sub.py                # fetch from the internet
    python3 build_safe_sub.py --from-dir DIR # use local src-*.txt files
    python3 build_safe_sub.py --out-dir OUT  # default: current directory
"""

import argparse
import base64
import binascii
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SOURCES = {
    "radikal_iran": "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/refs/heads/main/iran/configs.txt",
    "xsparvin": "https://raw.githubusercontent.com/xsparvin/xsparvin-config/main/configs.txt",
    "radikal_secure": "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt",
}
LOCAL_NAMES = {
    "radikal_iran": "src-iran.txt",
    "xsparvin": "src-xsparvin.txt",
    "radikal_secure": "src-secure.txt",
}
MAX_GLOBAL = 300
UA = "net-backup-builder/1.0 (public subscription mirror)"

# Shadowsocks: only these AEAD ciphers are accepted.
SS_AEAD_EXACT = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
}
SS_WEAK_HINTS = ("rc4", "des", "bf-cfb", "none", "table", "plain")
SS_WEAK_RE = re.compile(r"(^|-)(rc4|rc4-md5|des|des-cfb|bf-cfb|none|table|plain)($|-)")

LOCAL_HOST_RE = re.compile(
    r"^(localhost|localhost\.local|ip6-localhost|0\.0\.0\.0|::1?|127\.\d+\.\d+\.\d+|"
    r"10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
    r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
    r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|"
    r"169\.254\.\d+\.\d+)$",
    re.IGNORECASE,
)
PLACEHOLDER_HOST_RE = re.compile(
    r"(^|\.)(example\.com|example\.org|example\.net|test\.com|invalid|localhost)$",
    re.IGNORECASE,
)
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# APK kit (verified in scripts/tmp/iran-backup-kit-2027-01-01.json)
APKS = [
    {
        "name": "v2rayNG 2.3.15 (رسمی، arm64-v8a)",
        "url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15_arm64-v8a.apk",
        "sha256": "ec53590f042ebb3998169506164ca72eeb84de938d6ed8e888d3b10031f548e3",
        "size": "31.0 MB",
        "note": "کلاینت اصلی و متن‌باز (GPL-3.0) — پایدارترین انتخاب.",
    },
    {
        "name": "PattNG 2.4.9-P88 (arm64-v8a)",
        "url": "https://github.com/patterniha/PattNG/releases/download/2.4.9-P88/PattNG_2.4.9-P88_arm64-v8a.apk",
        "sha256": "8964daa4fc5dca8c4b58c2ce08b833376c9192934cfaa9d122fa410918e10efc",
        "size": "81.1 MB",
        "note": "فورک v2rayNG با Decoy222 برای دور زدن DPI؛ از همان مخزن رسمی patterniha.",
    },
    {
        "name": "Psiphon (رسمی، psiphon.ca)",
        "url": "https://psiphon.ca/PsiphonAndroid.apk",
        "sha256": None,
        "size": "41.7 MB",
        "note": "بدون حساب کاربری؛ جایگزین عمومی وقتی اینترنت خیلی بسته است. حجم فایل ممکن است با هر آپدیت عوض شود، پس هش ثابت ندارد؛ فقط از psiphon.ca بگیرید.",
    },
    {
        "name": "Shir o Khorshid 2026.12.28",
        "url": "https://github.com/shirokhorshid/shirokhorshid-android/releases/download/v2026.12.28-9a55795/ShirOKhorshid-2026.12.28.apk",
        "sha256": "0fcbf7b28ce59507d003fa8b2435ec68c634170c632bc547317daa9dcb80afb2",
        "size": "23.8 MB",
        "note": "فورک غیررسمی Psiphon با CDN fronting — فقط به‌عنوان ذخیره.",
    },
]

REPO = "efi-erfan/net-backup"
RAW = "https://raw.githubusercontent.com/" + REPO + "/main"


# --------------------------------------------------------------------------
# parsing helpers
# --------------------------------------------------------------------------

def b64_decode_loose(s):
    """Decode base64/base64url with or without padding."""
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def b64_encode_std(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def is_bad_host(host):
    if not host:
        return True
    h = host.strip().strip("[]")
    if not h or len(h) > 253:
        return True
    if LOCAL_HOST_RE.match(h) or PLACEHOLDER_HOST_RE.search(h):
        return True
    if ":" not in h and not HOSTNAME_RE.match(h):
        return True
    if "." not in h and h.lower() != "localhost" and ":" not in h:
        return True  # single-label internal hostname
    return False


def truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def falsy_or_empty(v):
    return str(v).strip().lower() in ("0", "false", "no", "off", "")


class Drop(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def clean_query(qs):
    """Return cleaned query string; raise Drop on insecure switches."""
    if not qs:
        return ""
    parts = qs.split("&")
    out = []
    for p in parts:
        if p == "":
            continue
        if "=" in p:
            k, v = p.split("=", 1)
        else:
            k, v = p, ""
        kl = urllib.parse.unquote(k).strip().lower()
        vl = urllib.parse.unquote(v).strip().lower()
        if kl in ("allowinsecure", "allow_insecure", "insecure", "skip-cert-verify", "skipcertverify"):
            if falsy_or_empty(vl):
                continue  # explicit "verify certificate" flag: redundant, strip cleanly
            raise Drop("insecure_tls_param")
        if kl == "verify":
            if vl in ("0", "false", "no", "off"):
                raise Drop("insecure_tls_param")
            continue  # verify=1 is the default behaviour, strip it
        if kl == "security" and vl in ("", "none", "auto"):
            raise Drop("no_tls_vless_trojan")
        out.append(p)
    return "&".join(out)


def parse_uri_line(line):
    """Parse one config line.

    Returns (proto, host, port, sni, path, normalized_uri).
    Raises Drop(reason) when the config must be discarded.
    """
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("//"):
        raise Drop("comment_or_blank")
    if "://" not in line:
        raise Drop("parse_error")
    proto, rest = line.split("://", 1)
    proto = proto.strip().lower()

    if proto in ("vless", "trojan"):
        return parse_vless_trojan(proto, rest)
    if proto == "vmess":
        return parse_vmess(rest)
    if proto == "ss":
        return parse_ss(rest)
    if proto in ("hysteria2", "hy2", "hysteria", "tuic", "wireguard", "wg", "socks", "http", "https", "ftp"):
        raise Drop("unsupported_proto")
    raise Drop("unsupported_proto")


def parse_vless_trojan(proto, rest):
    # split off fragment (# name)
    main = rest.split("#", 1)[0]
    if "?" in main:
        before_q, query = main.split("?", 1)
    else:
        before_q, query = main, ""
    # userinfo@host:port
    if "@" not in before_q:
        raise Drop("parse_error")
    userinfo, hostport = before_q.rsplit("@", 1)
    if not userinfo:
        raise Drop("parse_error")
    hostport = hostport.split("/", 1)[0]
    if hostport.startswith("["):
        if "]" not in hostport:
            raise Drop("parse_error")
        host, _, p = hostport[1:].partition("]")
        port_s = p.lstrip(":")
    else:
        if ":" not in hostport:
            raise Drop("parse_error")
        host, port_s = hostport.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError:
        raise Drop("parse_error")
    if not (0 < port < 65536) or is_bad_host(host):
        raise Drop("bad_host")

    params_raw = query
    q = {}
    for p in params_raw.split("&"):
        if "=" in p:
            k, v = p.split("=", 1)
            q[urllib.parse.unquote(k).strip().lower()] = urllib.parse.unquote(v).strip()
        elif p:
            q[urllib.parse.unquote(p).strip().lower()] = ""

    security = (q.get("security") or "").lower()
    if security not in ("tls", "reality"):
        raise Drop("no_tls_vless_trojan")

    # validate weak-TLS switches and clean redundant flags
    cleaned_query = clean_query(params_raw)

    sni = (q.get("sni") or q.get("peer") or "").strip()
    net_type = (q.get("type") or q.get("headerType") or "tcp").lower()
    path = q.get("path") or q.get("servicename") or ""
    try:
        path = urllib.parse.unquote(path)
    except Exception:
        pass

    if security == "reality":
        pbk = (q.get("pbk") or q.get("publickey") or "").strip()
        if not pbk or not sni:
            raise Drop("incomplete_reality")
    else:  # tls
        host_hdr = (q.get("host") or q.get("authority") or "").strip()
        if not sni and not host_hdr:
            raise Drop("missing_sni")
        if not sni:
            sni = host_hdr

    if not sni or is_bad_host(sni.split(",")[0].strip()):
        # sni may contain a real hostname (required for TLS validation)
        raise Drop("missing_sni")

    # rebuild: keep userinfo, host, port; drop the fragment (name is cosmetic)
    new_main = proto + "://" + userinfo + "@" + host + ":" + str(port)
    if cleaned_query:
        new_main += "?" + cleaned_query
    # keep a short ASCII-safe name only if present
    frag = ""
    if "#" in rest:
        raw_frag = rest.split("#", 1)[1].strip()
        frag = "#" + urllib.parse.quote(raw_frag[:60], safe=" -_|.:/()[]") if raw_frag else ""
    return (proto, host.lower(), port, sni.lower(), path, new_main + frag)


def parse_vmess(rest):
    body = rest.split("#", 1)[0].strip()
    # some lists give plain json after vmess://
    if body.startswith("{"):
        txt = body
    else:
        try:
            txt = b64_decode_loose(body).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            raise Drop("parse_error")
    try:
        j = json.loads(txt)
    except Exception:
        raise Drop("parse_error")
    if not isinstance(j, dict):
        raise Drop("parse_error")

    tls = str(j.get("tls", "")).strip().lower()
    if tls != "tls":
        raise Drop("plaintext_vmess")

    for k in ("insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "verify_cert"):
        if k in j:
            v = j[k]
            if isinstance(v, bool):
                if v:
                    raise Drop("insecure_tls_param")
                j.pop(k)
            elif truthy(v):
                raise Drop("insecure_tls_param")
            elif falsy_or_empty(v):
                j.pop(k)
            else:
                raise Drop("insecure_tls_param")

    add = str(j.get("add", "")).strip()
    try:
        port = int(str(j.get("port", "")).strip())
    except ValueError:
        raise Drop("parse_error")
    if not (0 < port < 65536) or is_bad_host(add):
        raise Drop("bad_host")

    sni = str(j.get("sni", "") or j.get("host", "") or "").strip()
    if not sni:
        raise Drop("missing_sni")
    # host can be comma separated list (CDN); sni must be a real host
    sni_first = sni.split(",")[0].strip()
    if is_bad_host(sni_first):
        raise Drop("bad_host")
    j["sni"] = sni  # normalize key presence
    path = str(j.get("path", "") or "")
    out = "vmess://" + base64.b64encode(
        json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return ("vmess", add.lower(), port, sni_first.lower(), path, out)


def parse_ss(rest):
    main = rest.split("#", 1)[0].strip()
    if "@" in main:
        userinfo_b64, hostport = main.rsplit("@", 1)
        try:
            dec = b64_decode_loose(userinfo_b64).decode("utf-8")
            if ":" not in dec:
                # maybe plain "method:password"
                dec = urllib.parse.unquote(userinfo_b64) if ":" in urllib.parse.unquote(userinfo_b64) else ""
        except Exception:
            dec = urllib.parse.unquote(userinfo_b64)
        if ":" not in dec:
            raise Drop("parse_error")
        method = dec.split(":", 1)[0].strip().lower()
        # hostport may have plugin query
        hostport = hostport.split("/", 1)[0].split("?", 1)[0]
        if ":" not in hostport:
            raise Drop("parse_error")
        host, port_s = hostport.rsplit(":", 1)
    else:
        # legacy: ss://base64(method:password@host:port)
        try:
            dec = b64_decode_loose(main).decode("utf-8")
        except Exception:
            raise Drop("parse_error")
        if "@" not in dec or ":" not in dec:
            raise Drop("parse_error")
        cred, hostport = dec.rsplit("@", 1)
        if ":" not in hostport:
            raise Drop("parse_error")
        method = cred.split(":", 1)[0].strip().lower()
        host, port_s = hostport.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError:
        raise Drop("parse_error")
    if not (0 < port < 65536) or is_bad_host(host):
        raise Drop("bad_host")

    if any(w in method for w in SS_WEAK_HINTS) or SS_WEAK_RE.search(method):
        raise Drop("weak_ss_cipher")
    if method not in SS_AEAD_EXACT and not method.startswith("2022-blake3-"):
        raise Drop("weak_ss_cipher")

    # strip any plaintext plugin params? keep original line as-is (fragment kept)
    out = "ss://" + rest.strip()
    path = main  # unique per credential; dedup below uses host/port + path component
    return ("ss", host.lower(), port, "", "", out)


# --------------------------------------------------------------------------
# processing
# --------------------------------------------------------------------------

def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/plain,*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        return r.status, data.decode("utf-8", errors="replace")


def process_group(name, texts):
    """texts: list of (source_label, text). Returns (kept_list, stats)."""
    stats = {
        "sources": {}, "raw_lines": 0,
        "kept": 0,
        "dropped": {},
    }
    for label, text in texts:
        lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
        stats["sources"][label] = len(lines)
        stats["raw_lines"] += len(lines)

    kept = []
    seen = set()
    for label, text in texts:
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("//"):
                continue
            try:
                proto, host, port, sni, path, out = parse_uri_line(s)
            except Drop as d:
                stats["dropped"][d.reason] = stats["dropped"].get(d.reason, 0) + 1
                continue
            key = (proto, host, port, sni, path)
            if proto == "ss":
                key = (proto, host, port, "", "")
            if key in seen:
                stats["dropped"]["duplicate"] = stats["dropped"].get("duplicate", 0) + 1
                continue
            seen.add(key)
            kept.append(out)
    stats["kept"] = len(kept)
    return kept, stats


def write_outputs(out_dir, iran_lines, iran_stats, global_lines, global_stats, fetched_at_utc):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "safe-iran.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(iran_lines) + ("\n" if iran_lines else ""))
    with open(os.path.join(out_dir, "safe-iran-b64.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(b64_encode_std("\n".join(iran_lines)) + "\n")
    with open(os.path.join(out_dir, "safe-global.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(global_lines) + ("\n" if global_lines else ""))
    with open(os.path.join(out_dir, "safe-global-b64.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(b64_encode_std("\n".join(global_lines)) + "\n")

    stats = {
        "generated_at_utc": fetched_at_utc,
        "repo": REPO,
        "iran": dict(iran_stats, kept_output=len(iran_lines)),
        "global": dict(global_stats, kept_output=len(global_lines), cap=MAX_GLOBAL),
        "sources": SOURCES,
    }
    with open(os.path.join(out_dir, "stats.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
        f.write("\n")
    return stats


def fmt_dropped(d):
    names = {
        "insecure_tls_param": "پرچم تأیید نکردن گواهی TLS (allowInsecure/insecure/verify=0)",
        "no_tls_vless_trojan": "VLESS/Trojan بدون TLS یا Reality",
        "plaintext_vmess": "VMess بدون TLS (رمزنگاری رمزنگاری‌نشده در برابر شنود)",
        "weak_ss_cipher": "Shadowsocks با رمز ضعیف/قدیمی (rc4، des، bf-cfb، none، table …)",
        "incomplete_reality": "Reality ناقص (بدون pbk یا sni)",
        "missing_sni": "TLS بدون SNI معتبر",
        "bad_host": "آدرس محلی/خصوصی/نامعتبر (127.0.0.1، 10.x، 192.168.x …)",
        "parse_error": "خط تجزیه‌نشده/خراب",
        "unsupported_proto": "پروتکل پشتیبانی‌نشده (hysteria2 و …)",
        "duplicate": "تکراری",
    }
    if not d:
        return "—"
    return "، ".join("%s: %d" % (names.get(k, k), v) for k, v in sorted(d.items(), key=lambda kv: -kv[1]))


def render_readme(stats, worker_url=""):
    iran, glob = stats["iran"], stats["global"]
    gen = stats["generated_at_utc"]
    iran_raw = sum(iran["sources"].values())
    glob_raw = sum(glob["sources"].values())

    lines = []
    A = lines.append
    A("# net-backup — اشتراک‌های پاک‌شده و امن برای ایران")
    A("")
    A("> آخرین به‌روزرسانی خودکار: **%s (UTC)** — هر ۶ ساعت توسط GitHub Actions." % gen)
    A("")
    A("این مخزن فقط URLهای **عمومی و رایگان** سرورهای خروج دیگران را فیلتر می‌کند. هیچ اطلاعات شخصی، سرور یا کلید خصوصی‌ای اینجا نیست.")
    A("")
    A("## هشدار امنیتی — لطفاً بخوانید")
    A("")
    A("- این‌ها **سرورهای خروج شخص ثالث و ناشناس** هستند. ترافیک شما از دست اپراتور آن سرور می‌گذرد؛ پس **فقط برای تلگرام و وب‌گردی** استفاده کنید.")
    A("- **هرگز** برای بانک، ایمیل، حساب‌های شخصی، ورود به سایت‌ها یا پرداخت از این کانفیگ‌ها استفاده نکنید.")
    A("- فیلترهای این مخزن فقط کانفیگ‌های ناامن را حذف می‌کنند (بدون TLS/Reality، با `allowInsecure=1`، VMess بدون TLS، Shadowsocks با رمز ضعیف). این یعنی «کمتر شنودپذیر»، نه «قابل‌اعتماد».")
    A("")
    A("## لینک‌های مستقیم اشتراک (Subscription)")
    A("")
    A("این لینک‌ها را در v2rayNG یا PattNG وارد کنید (Subscriptions ← Add):")
    A("")
    A("| اشتراک | لینک (base64 برای اپ) | لینک متن خام |")
    A("|---|---|---|")
    A("| ایران (پیشنهادی برای داخل ایران) | `%s/safe-iran-b64.txt` | `%s/safe-iran.txt` |" % (RAW, RAW))
    A("| جهانی | `%s/safe-global-b64.txt` | `%s/safe-global.txt` |" % (RAW, RAW))
    A("")
    if worker_url:
        A("### آینه‌ی Cloudflare Workers (اگر GitHub باز نشد)")
        A("")
        A("- صفحه راهنما: %s/" % worker_url)
        A("- اشتراک ایران: %s/sub/iran" % worker_url)
        A("- اشتراک ایران (متن خام): %s/sub/iran-raw" % worker_url)
        A("- اشتراک جهانی: %s/sub/global" % worker_url)
        A("")
    A("### وضعیت آخرین پاکسازی")
    A("")
    A("| گروه | خط خام | سالم و یکتا | حذف‌شده |")
    A("|---|---|---|---|")
    A("| ایران (0xRadikal/iran + xsparvin) | %d | **%d** | %d |" % (iran_raw, iran["kept"], iran_raw - iran["kept"]))
    A("| جهانی (0xRadikal/secure، سقف %d) | %d | **%d** | %d |" % (MAX_GLOBAL, glob_raw, glob["kept"], glob_raw - glob["kept"]))
    A("")
    A("- دلایل حذف در گروه ایران: %s" % fmt_dropped(iran["dropped"]))
    A("- دلایل حذف در گروه جهانی (پیش از اعمال سقف): %s" % fmt_dropped(glob["dropped"]))
    A("- آمار کامل: `stats.json`")
    A("")
    A("## اپ‌های رسمی اندروید (فقط از لینک‌های زیر بگیرید)")
    A("")
    A("| اپ | حجم | SHA-256 | لینک |")
    A("|---|---|---|---|")
    for a in APKS:
        sha = "`%s`" % a["sha256"] if a["sha256"] else "— (هش ثابت ندارد)"
        A("| %s | %s | %s | [دانلود](%s) |" % (a["name"], a["size"], sha, a["url"]))
    A("")
    for a in APKS:
        A("- **%s** — %s" % (a["name"], a["note"]))
    A("")
    A("بعد از دانلود، هش SHA-256 فایل را با مقدار جدول بسنجید (در اندروید با اپ مدیریت فایل یا `sha256sum`). اگر یکی نبود، نصب نکنید.")
    A("")
    A("## چه چیزی حذف می‌شود؟")
    A("")
    A("- هر کانفیگ با `allowInsecure=1` / `insecure=1` / `verify=0` یا معادل آن در VMess")
    A("- VLESS/Trojan بدون `security=tls` یا `security=reality`؛ Reality ناقص (بدون `pbk`/`sni`)")
    A("- VMess بدون `tls` (VMess رمزنگاری‌نشده)")
    A("- Shadowsocks با رمز ضعیف/قدیمی (rc4، des، bf-cfb، none، table، …) — فقط AEAD")
    A("- آدرس‌های محلی/خصوصی (127.0.0.1، 10.x، 192.168.x، localhost …) که روی گوشی کار نمی‌کنند")
    A("- تکراری‌ها بر اساس (پروتکل، میزبان، پورت، مسیر/SNI)")
    A("")
    A("## به‌روزرسانی خودکار")
    A("")
    A("- `.github/workflows/update.yml` هر ۶ ساعت (و با دکمه Manual run) `build_safe_sub.py` را اجرا می‌کند و در صورت تغییر، فایل‌ها را دوباره کامیت می‌کند.")
    A("- منابع: `0xRadikal/Free-v2ray-Configs` (شاخه‌های iran و secure) و `xsparvin/xsparvin-config`.")
    A("")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-dir", default=None, help="use local src-*.txt instead of fetching")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--worker-url", default=os.environ.get("WORKER_URL", ""))
    args = ap.parse_args()

    texts = {}
    for key, url in SOURCES.items():
        if args.from_dir:
            path = os.path.join(args.from_dir, LOCAL_NAMES[key])
            with open(path, encoding="utf-8", errors="replace") as f:
                texts[key] = f.read()
            print("loaded %s from %s" % (key, path))
        else:
            try:
                status, text = fetch(url)
            except Exception as e:
                print("WARN: fetch failed for %s: %s" % (key, e), file=sys.stderr)
                texts[key] = ""
                continue
            texts[key] = text
            print("fetched %s HTTP %s (%d chars)" % (key, status, len(text)))

    fetched_at = time.strftime("%Y-%m-%d %H:%M", time.gmtime())

    iran_kept, iran_stats = process_group(
        "iran",
        [("radikal_iran", texts["radikal_iran"]), ("xsparvin", texts["xsparvin"])],
    )
    glob_kept, glob_stats = process_group("global", [("radikal_secure", texts["radikal_secure"])])
    glob_kept = glob_kept[:MAX_GLOBAL]
    glob_stats["kept_after_cap"] = len(glob_kept)

    stats = write_outputs(args.out_dir, iran_kept, iran_stats, glob_kept, glob_stats, fetched_at)
    with open(os.path.join(args.out_dir, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(render_readme(stats, args.worker_url))

    print("IRAN: raw=%d kept=%d dropped=%s" % (
        iran_stats["raw_lines"], iran_stats["kept"], json.dumps(iran_stats["dropped"], ensure_ascii=False)))
    print("GLOBAL: raw=%d kept=%d dropped=%s" % (
        glob_stats["raw_lines"], glob_stats["kept"], json.dumps(glob_stats["dropped"], ensure_ascii=False)))


if __name__ == "__main__":
    main()
