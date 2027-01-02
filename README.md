# net-backup — اشتراک‌های پاک‌شده و امن برای ایران

> آخرین به‌روزرسانی خودکار: **2027-01-02 07:14 (UTC)** — هر ۶ ساعت توسط GitHub Actions.

این مخزن فقط URLهای **عمومی و رایگان** سرورهای خروج دیگران را فیلتر می‌کند. هیچ اطلاعات شخصی، سرور یا کلید خصوصی‌ای اینجا نیست.

## هشدار امنیتی — لطفاً بخوانید

- این‌ها **سرورهای خروج شخص ثالث و ناشناس** هستند. ترافیک شما از دست اپراتور آن سرور می‌گذرد؛ پس **فقط برای تلگرام و وب‌گردی** استفاده کنید.
- **هرگز** برای بانک، ایمیل، حساب‌های شخصی، ورود به سایت‌ها یا پرداخت از این کانفیگ‌ها استفاده نکنید.
- فیلترهای این مخزن فقط کانفیگ‌های ناامن را حذف می‌کنند (بدون TLS/Reality، با `allowInsecure=1`، VMess بدون TLS، Shadowsocks با رمز ضعیف). این یعنی «کمتر شنودپذیر»، نه «قابل‌اعتماد».

## لینک‌های مستقیم اشتراک (Subscription)

این لینک‌ها را در v2rayNG یا PattNG وارد کنید (Subscriptions ← Add):

| اشتراک | لینک (base64 برای اپ) | لینک متن خام |
|---|---|---|
| ایران (پیشنهادی برای داخل ایران) | `https://raw.githubusercontent.com/efi-erfan/net-backup/main/safe-iran-b64.txt` | `https://raw.githubusercontent.com/efi-erfan/net-backup/main/safe-iran.txt` |
| جهانی | `https://raw.githubusercontent.com/efi-erfan/net-backup/main/safe-global-b64.txt` | `https://raw.githubusercontent.com/efi-erfan/net-backup/main/safe-global.txt` |

### آینه‌ی Cloudflare Workers (اگر GitHub باز نشد)

- صفحه راهنما: https://efi-safe-sub.efi-erfan.workers.dev/
- اشتراک ایران: https://efi-safe-sub.efi-erfan.workers.dev/sub/iran
- اشتراک ایران (متن خام): https://efi-safe-sub.efi-erfan.workers.dev/sub/iran-raw
- اشتراک جهانی: https://efi-safe-sub.efi-erfan.workers.dev/sub/global

### وضعیت آخرین پاکسازی

| گروه | خط خام | سالم و یکتا | حذف‌شده |
|---|---|---|---|
| ایران (0xRadikal/iran + xsparvin) | 147 | **123** | 24 |
| جهانی (0xRadikal/secure، سقف 300) | 3049 | **3036** | 13 |

- دلایل حذف در گروه ایران: آدرس محلی/خصوصی/نامعتبر (127.0.0.1، 10.x، 192.168.x …): 10، تکراری: 6، VMess بدون TLS (رمزنگاری رمزنگاری‌نشده در برابر شنود): 5، VLESS/Trojan بدون TLS یا Reality: 1، TLS بدون SNI معتبر: 1، پرچم تأیید نکردن گواهی TLS (allowInsecure/insecure/verify=0): 1
- دلایل حذف در گروه جهانی (پیش از اعمال سقف): پروتکل پشتیبانی‌نشده (hysteria2 و …): 4، Reality ناقص (بدون pbk یا sni): 4، TLS بدون SNI معتبر: 3، VLESS/Trojan بدون TLS یا Reality: 2
- آمار کامل: `stats.json`

## اپ‌های رسمی اندروید (فقط از لینک‌های زیر بگیرید)

| اپ | حجم | SHA-256 | لینک |
|---|---|---|---|
| v2rayNG 2.3.15 (رسمی، arm64-v8a) | 31.0 MB | `ec53590f042ebb3998169506164ca72eeb84de938d6ed8e888d3b10031f548e3` | [دانلود](https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15_arm64-v8a.apk) |
| PattNG 2.4.9-P88 (arm64-v8a) | 81.1 MB | `8964daa4fc5dca8c4b58c2ce08b833376c9192934cfaa9d122fa410918e10efc` | [دانلود](https://github.com/patterniha/PattNG/releases/download/2.4.9-P88/PattNG_2.4.9-P88_arm64-v8a.apk) |
| Psiphon (رسمی، psiphon.ca) | 41.7 MB | — (هش ثابت ندارد) | [دانلود](https://psiphon.ca/PsiphonAndroid.apk) |
| Shir o Khorshid 2026.12.28 | 23.8 MB | `0fcbf7b28ce59507d003fa8b2435ec68c634170c632bc547317daa9dcb80afb2` | [دانلود](https://github.com/shirokhorshid/shirokhorshid-android/releases/download/v2026.12.28-9a55795/ShirOKhorshid-2026.12.28.apk) |

- **v2rayNG 2.3.15 (رسمی، arm64-v8a)** — کلاینت اصلی و متن‌باز (GPL-3.0) — پایدارترین انتخاب.
- **PattNG 2.4.9-P88 (arm64-v8a)** — فورک v2rayNG با Decoy222 برای دور زدن DPI؛ از همان مخزن رسمی patterniha.
- **Psiphon (رسمی، psiphon.ca)** — بدون حساب کاربری؛ جایگزین عمومی وقتی اینترنت خیلی بسته است. حجم فایل ممکن است با هر آپدیت عوض شود، پس هش ثابت ندارد؛ فقط از psiphon.ca بگیرید.
- **Shir o Khorshid 2026.12.28** — فورک غیررسمی Psiphon با CDN fronting — فقط به‌عنوان ذخیره.

بعد از دانلود، هش SHA-256 فایل را با مقدار جدول بسنجید (در اندروید با اپ مدیریت فایل یا `sha256sum`). اگر یکی نبود، نصب نکنید.

## چه چیزی حذف می‌شود؟

- هر کانفیگ با `allowInsecure=1` / `insecure=1` / `verify=0` یا معادل آن در VMess
- VLESS/Trojan بدون `security=tls` یا `security=reality`؛ Reality ناقص (بدون `pbk`/`sni`)
- VMess بدون `tls` (VMess رمزنگاری‌نشده)
- Shadowsocks با رمز ضعیف/قدیمی (rc4، des، bf-cfb، none، table، …) — فقط AEAD
- آدرس‌های محلی/خصوصی (127.0.0.1، 10.x، 192.168.x، localhost …) که روی گوشی کار نمی‌کنند
- تکراری‌ها بر اساس (پروتکل، میزبان، پورت، مسیر/SNI)

## به‌روزرسانی خودکار

- `.github/workflows/update.yml` هر ۶ ساعت (و با دکمه Manual run) `build_safe_sub.py` را اجرا می‌کند و در صورت تغییر، فایل‌ها را دوباره کامیت می‌کند.
- منابع: `0xRadikal/Free-v2ray-Configs` (شاخه‌های iran و secure) و `xsparvin/xsparvin-config`.

