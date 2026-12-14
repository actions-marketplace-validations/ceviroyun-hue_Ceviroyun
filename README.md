# PHP Security Scanner | PHP Güvenlik Tarayıcısı

![PHP Security Scanner | PHP Güvenlik Tarayıcısı — proje kapağı](docs/images/proje-kapak.jpg)

[![PHP checks](https://github.com/ceviroyun-hue/Ceviroyun/actions/workflows/tests.yml/badge.svg)](https://github.com/ceviroyun-hue/Ceviroyun/actions/workflows/tests.yml)
[MIT License](LICENSE) · [GitHub Marketplace](https://github.com/marketplace/actions/ceviroyun-php-security-scanner) · [Packagist](https://packagist.org/packages/ceviroyun-hue/php-security-scanner)

## Türkçe

**PHP Security Scanner**, cPanel ve paylaşımlı hosting ortamları için geliştirilmiş, açık kaynaklı, kendi sunucunuzda çalışan salt okunur PHP güvenlik tarayıcısıdır. Temel tarama veritabanı, Composer veya haricî API gerektirmez. Tespit edilen kodu çalıştırmaz, kaynak dosyalarını değiştirmez veya silmez.

### Neleri inceler?

| Özellik | İşlev |
|---|---|
| Zararlı kod göstergeleri | Olası web shell (c99, Webr00t ve bypass-shell ad göstergeleri), birlikte görülen risk işaretleri, görsel/log içinde PHP, şüpheli dosya uzantıları ve uyumsuz görsel başlıkları |
| Statik güvenlik analizi | Olası SQL injection, XSS, güvensiz dosya dahil etme, nesne çözümleme ve doğrudan kullanıcı girdisiyle dosya erişimi |
| Gizli bilgi kontrolü | Potansiyel gömülü erişim anahtarları ve tırnaklı/tırnaksız .env değerleri |
| Bilinen paket açıkları (isteğe bağlı) | OSV/CVE ve CISA KEV; kök composer.lock sürümleri, son güncelleme ve özel önbellek |
| cPanel yapılandırma incelemesi | .htaccess, .user.ini, php.ini risk göstergeleri; etkin sunucu ayarlarının doğrulanması değildir |
| Tarama geçmişi ve zamanlama | Son 30 özel özet, karşılaştırma ve isteğe bağlı CLI monitor |
| Dosya bütünlüğü | SHA-256 ile güvenilir referansa göre yeni, değişen ve kayıp dosyalar |
| Yönetim paneli | Türkçe/İngilizce, mobil uyumlu arayüz, önem filtreleri ve JSON rapor |
| Güvenli çalışma | Yerel dizin sınırı, oturum ve CSRF kontrolleri, giriş sınırı; otomatik silme yok |

### Zamanlanmış güvenlik takibi (v1.3.0)

cPanel Cron Jobs bölümünden aşağıdaki komutu kendi kullanıcı yolunuza uyarlayarak planlayabilirsiniz. Bu komut yerel taramayı çalıştırır, özel raporu ve son 30 özetlik geçmişi günceller:

```sh
php /home/CPANEL_KULLANICI/php-security-scanner-private/bin/scan.php monitor
```

Yüksek önem göstergesi, güvenilir referansa göre dosya farkı, güncel bilinen sömürü eşleşmesi veya kısmi/sınırlandırılmış tarama varsa dosya adı veya kaynak kod içermeyen uyarı üretir. Normal durumda çıktı üretmez. Hosting cron e-posta desteği varsa bildirim adresini siz ayarlayabilirsiniz; uygulama kendi başına e-posta veya Telegram isteği göndermez. [Türkçe ayrıntılar](README.tr.md#zamanlanmış-tarama-ve-geçmiş).

### Güncel güvenlik duyuruları — CVE / OSV / CISA KEV

PHP 8.1+ ve cURL ile isteğe bağlı olarak **kendi projenizin** kök `composer.lock` dosyasındaki Packagist paketleri güncel güvenlik duyurularına göre sorgulanabilir. OSV API'sine yalnızca paket adları ve sürümleri iletilir. CISA KEV, bilinen aktif sömürü listesi olarak ayrı bir öncelik sinyali sağlar. Web paneli ağ isteği yapmaz; sonucu özel önbellekten okur.

```sh
cd /home/CPANEL_KULLANICI/php-security-scanner-private
php bin/advisories.php refresh --allow-network
```

24 saati aşan önbellek eski olarak işaretlenir; kilit dosyası değişince önceki eşleşmeler gösterilmez. KEV alınamazsa sömürü durumu bilinmiyor olarak gösterilir. Metasploit veya exploit kodları çalıştırılmaz. [Ayrıntılı Türkçe rehber](README.tr.md#güncel-paket-açığı-kontrolü-cve).

### Görselli hızlı başlangıç

![cPanel üzerinde özel ve herkese açık klasörlerin doğru yerleşimi](docs/images/cpanel-kurulum.png)

**[Kaynak kodu ZIP olarak indir](https://github.com/ceviroyun-hue/Ceviroyun/archive/refs/heads/main.zip)** · [Adım adım Türkçe kurulum](README.tr.md#kurulum)

![Tarama panelinin dört adımlı kullanım akışı](docs/images/kullanim-akisi.png)

*Görseller kurulum ve kullanım şemalarıdır; panelin gerçek ekran görüntüsü değildir.*

### Örnek tespit raporu

![v1.2.0 örnek tarama: 6 sentetik dosya, 5 bulgu, 1 yüksek ve 4 orta](docs/images/tespit-raporu.png)

Görsel gerçek yerel test çıktısındaki sonuçlardan oluşturulmuş bir şemadır. Bir müşteri sitesinin raporu veya panel ekran görüntüsü değildir. Tekrar üretmek için `php tests/demo-report.php` çalıştırın.

### Kurulum ve kullanım

1. GitHub'da **Code → Download ZIP** ile kaynak kodlarını indirin.
2. [Türkçe cPanel kurulum rehberini](README.tr.md) uygulayın. Özel config, oturum ve raporları sunucunun herkese açık web dizininin dışında tutun.
3. HTTPS üzerinden paneli açın, tarama başlatın ve her bulguyu elle doğrulayın.
4. [Örnek raporun nasıl okunacağını ve sık karşılaşılan kurulum sorunlarını](README.tr.md#örnek-bulgular-nasıl-okunur) inceleyin.

> Bu araç güvenlik açığı veya zararlı yazılımın kesin kanıtı değildir. Sezgisel kontroller yanlış pozitif ve yanlış negatif üretebilir. Yalnızca tarama izniniz olan yerel dosyaları inceleyin. Canlı ortamdan önce test ortamında deneyin.

[🔧 Türkçe kurulum](README.tr.md) · [Otomatik testler](https://github.com/ceviroyun-hue/Ceviroyun/actions) · [Test raporu](TEST-RESULTS.md) · [Güvenlik politikası](SECURITY.md)

## English

A lightweight, self-hosted, read-only PHP security review assistant for cPanel and shared hosting. Core scans require no database, Composer, external API, telemetry, or execution of scanned source. The optional CLI advisory refresh uses OSV and CISA KEV over verified HTTPS.

**Version:** 1.4.0-beta.2 · **Maintainer:** [ceviroyun-hue](https://github.com/ceviroyun-hue) · MIT

[ Türkçe kurulum ve kullanım ](README.tr.md) · [Security policy](SECURITY.md) · [Test results](TEST-RESULTS.md)

## What it does

- Heuristic signatures for potential web shells (c99, Webr00t and bypass-shell name indicators, not family attribution), combined suspicious indicators, obfuscation, unsafe direct input in SQL, output, includes, deserialization, uploads and direct user input to filesystem calls.
- Detects possible embedded credentials (including unquoted dotenv values) and PHP tags in image/log/unexpected file types, suspicious double extensions and mismatched image headers; reports rule IDs and line numbers, never the matched source or credential value.
- SHA-256 file integrity comparison with an explicitly trusted baseline: new, modified and missing files.
- World-writable file detection, bounded local traversal, no symbolic-link following, no automatic remediation.
- Responsive TR/EN dashboard, severity filters, private JSON reports and CLI scanning.
- Password hashing, server-side sessions, timeouts, CSRF validation, login throttling, HTTPS-only web access.

This tool does **not** prove that a website is secure or that a finding is exploitable. It is a regex-based triage aid, not a malware signature feed, runtime antivirus, full data-flow analyzer, HTTP vulnerability scanner or dependency audit. Review results manually. There is no fabricated security score.

## Quick start (illustrated)

See the [directory layout](docs/images/cpanel-kurulum.png), [usage flow](docs/images/kullanim-akisi.png), [illustrated sample findings](docs/images/tespit-raporu.png) and [Turkish installation guide](README.tr.md). These are explanatory diagrams, not screenshots. [Download source ZIP](https://github.com/ceviroyun-hue/Ceviroyun/archive/refs/heads/main.zip).

## Optional advisory refresh

Run `php bin/advisories.php refresh --allow-network` from the private directory with PHP cURL and HTTPS egress. Only exact package names and versions from the root Composer lock are sent to [OSV](https://google.github.io/osv.dev/post-v1-query/); [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) is downloaded for CVE alias prioritization. The authenticated dashboard and JSON export read a private cache, flag data older than 24 hours, and invalidate results after a lockfile change. API errors preserve the previous cache. No exploits, active probes, or Metasploit modules are executed. No lockfile means no advisory coverage; this is not a scan of PHP itself, WordPress plugins or operating-system packages. Verify actually deployed versions, including patched/backported versions, with your vendor. See [tests](TEST-RESULTS.md).

## Requirements

- PHP 8.1+ with session, PCRE, JSON, hash, SPL and standard filesystem support. Prefer a PHP version still receiving security updates.
- Linux/cPanel with Apache or compatible hosting, HTTPS, PHP file permissions and a private directory outside **all** served document roots.
- cPanel Terminal or SSH for the recommended setup. If unavailable, create the password hash on a trusted PHP CLI elsewhere and use the example configuration.
- HTTPS termination must cause PHP to receive a trusted `HTTPS=on` indication; the app does not trust arbitrary forwarded headers.

## Install on cPanel

1. Select PHP 8.1+ in MultiPHP Manager. Enable HTTPS.
2. Extract the ZIP locally. Upload **only the contents of** `public/` to the target account's `public_html/scanner/`.
3. Upload the contents of `private/` to `/home/CPANEL_USER/php-security-scanner-private/` (a sibling of `public_html`, *not* inside it). The resulting structure must look like:

```
/home/CPANEL_USER/
├── php-security-scanner-private/
│   ├── src/
│   ├── bin/
│   ├── config.example.php
│   ├── config.php            # generated in next step
│   └── data/                # generated at runtime
└── public_html/
    └── scanner/
        ├── index.php
        ├── style.css
        └── .htaccess
```

4. From cPanel Terminal (replace CPANEL_USER and the username):

```sh
cd /home/CPANEL_USER/php-security-scanner-private
chmod 700 .
php bin/install.php /home/CPANEL_USER/public_html admin
```

The installer creates a random 36-character password and saves only its hash. Copy the displayed password directly to a password manager. Do not send it to GitHub, a chat or public logs. Installation never changes an existing config. Where the default CLI PHP is older than 8.1, select the compatible EA-PHP CLI binary provided by your host.

5. Open `https://YOUR-DOMAIN/scanner/`, sign in and run a scan. The UI defaults to Turkish. Press EN to change language. Only accept the baseline after comparing files against independently verified clean copies.

The default path assumes the layout shown. A custom layout can set the trusted server environment variable `PSS_PRIVATE_DIR` to the absolute private directory. Add the actual installed public scanner directory to `config.php`'s `exclude` array so CLI and web scans have identical scope. The web UI also excludes itself automatically. Never put the private folder or its backup archives in a document root. Restrict the panel to trusted IPs or additional host authentication if possible.

### Without Terminal

On a trusted computer with PHP CLI, run the provided installer locally against an existing directory, save its generated password, then update the generated config's `scan_root` and `exclude` to the server paths. Alternatively generate your own password/hash locally using a secure method and configure it via `config.example.php`. Upload `config.php` to the private directory with mode 600. Do not use online password-hash generators. If the hosting PHP user cannot read private files due to restrictive hosting settings, ask the host to adjust private access, not web exposure.

### CLI

```sh
cd /home/CPANEL_USER/php-security-scanner-private
php bin/scan.php scan
# Only after independently verifying that the site files are clean:
php bin/scan.php baseline --trusted
```

Reports and reference hashes are stored in private `data/`. Keep that directory private (0700); files are created with 0600. CLI outputs JSON with relative filenames, not source text. Do not publish reports; filenames and findings are sensitive. The latest detailed report and baseline plus the most recent 30 path-free summary records are retained.

## Scan scope and limits

Defaults: 5,000 visited files; 2 MiB per file; 12 seconds for web (60 seconds minimum for CLI). Configure in private `config.php`. The traversal skips symlinks, nonregular files, oversized files, explicit exclusions, `.git`, `vendor` and `node_modules` directory trees. Signature analysis applies primarily to PHP and recognized text files; hashing covers the other readable regular files within limits. A report has separate visit/hash/skip/error counts, and lists up to 2,000 findings. One matching line per rule per file is recorded; counters include matches omitted by the list cap. When the cap is reached, higher-severity findings replace lower-severity details so the limited report prioritizes urgent review. A completed traversal is not full coverage. Partial scans do not infer deletions, and incomplete or truncated scans cannot become baselines. A baseline covers only files successfully hashed; files exceeding limits cannot be compared. Changing the root, exclusions or per-file byte limit invalidates the baseline.

Do not scan an account-wide or shared directory that you do not control. Restrict PHP filesystem access at the OS/hosting layer. Scanning active sites can see concurrently changing files, so the report is not a filesystem snapshot. A hostile process with write access to the scanner's private directory or changes during traversal is outside this tool's threat model. Back up the site and have a qualified person inspect suspected compromise. No clean-up actions are included.

## Tests

```sh
php tests/run.php
php tests/advisories.php
php tests/operational.php
find private public tests -name '*.php' -print0 | xargs -0 -n1 php -l
```

See [TEST-RESULTS.md](TEST-RESULTS.md) for actual results and limitations. GitHub Actions runs lint, scanner and controller checks for PHP 8.1–8.5. See the [latest workflow runs](https://github.com/ceviroyun-hue/Ceviroyun/actions).

## Contributing

Open an issue with a synthetic fixture, expected rule ID and a description of the false positive or missing detection. Never share credentials, private customer data or live web shells. Pull requests are welcome; run the local test suite first. License: MIT.

Authentication design guidance: [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) and [CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). This is not an OWASP certification or audit.

## Integrate with your own repository / Başka depolara entegre edin

Run the independent, read-only CLI with `php bin/pss-scan /path/to/project`.
Other repositories can use the reusable GitHub Action or install the package
via [Packagist](https://packagist.org/packages/ceviroyun-hue/php-security-scanner). No web panel or database is required.
[GitHub Actions & Composer setup / Türkçe entegrasyon rehberi](docs/integrations.md).
Marketplace and Packagist listings are live. Independent downstream adoption is not yet verified.

```sh
composer require --dev "ceviroyun-hue/php-security-scanner:1.4.0-beta.2"
php vendor/bin/pss-scan . --fail-on=high
```

**Community beta testing / Gönüllü beta testleri:** [Join the feedback and compatibility issue / Test sonuçlarını ve önerilerini paylaş](https://github.com/ceviroyun-hue/Ceviroyun/issues/3). Test only authorized staging environments or repositories. Never share private source, credentials or full scan reports.
