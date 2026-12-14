# PHP Security Scanner – Türkçe rehber

![PHP Security Scanner | PHP Güvenlik Tarayıcısı — proje kapağı](docs/images/proje-kapak.jpg)

PHP 8.1+, cPanel ve paylaşımlı hosting için kendi sunucunuzda çalışan salt okunur güvenlik inceleme aracı. Temel yerel tarama veritabanı, Composer, API veya dış ağ bağlantısı gerektirmez.

**Sürüm:** 1.4.0-beta.2 · **Proje sahibi:** [ceviroyun-hue](https://github.com/ceviroyun-hue) · MIT

## Zamanlanmış tarama ve geçmiş

1. Panelde **Tarama başlat** düğmesiyle ilk taramayı tamamlayın. Site dosyalarının temizliğini bağımsız doğrularsanız güvenilir referans oluşturun.
2. cPanel → **Cron Jobs / Cron İşleri** → hostinginizin izin verdiği aralıkta, örneğin günlük bir görev oluşturun.
3. PHP CLI yolunuz ve kullanıcı dizininiz hostinginizde farklı olabilir. Komutu gerçek özel dizine göre uyarlayın:

```sh
php /home/CPANEL_KULLANICI/php-security-scanner-private/bin/scan.php monitor
```

4. Hosting cron çıktısını mail ile iletebiliyorsa cPanel'de kendi adresinizi ayarlayın. Uygulama doğrudan mail, Telegram veya ağ isteği göndermiyor. Uyarı metni yalnızca sayısal özet içerir; kaynak ve dosya isimleri yoktur. Orta önem bulguları tek başına cron uyarısı oluşturmaz. Referans yoksa dosya değişikliği kıyaslanamaz.
5. Panelin **Tarama geçmişi** bölümünde en son 30 özet, tarih, tarama yöntemi, önem sayısı ve kapsam görünür. Yalnızca aynı kapsam/sürümde, tamamlanmış ve kesilmemiş iki olağan tarama arasında sayı farkı gösterilir. Sayı farkı benzersiz yeni bulgu sayısı değildir.

## cPanel yapılandırma kontrolü

| Kural | Kontrol |
|---|---|
| C001 | Hata gösterimi açık olabilecek yapılandırma |
| C002 | Otomatik dosya dahil etme yönergesi (meşru olabilir) |
| C003 | Uzak dosya dahil etme ayarı |
| C004 | Dizin listeleme yönergesi |
| C005 | Oturum çerezi koruma ayarları |
| C006 | Yapılandırma incelemesi 256 KiB ile sınırlı |

Yalnızca tarama kökünde erişilebilen .htaccess, .user.ini ve php.ini dosyalarının metnini inceleyip kural ve satır bilgisi döndürür. Bu ayarların sunucuda gerçekten geçerli olup olmadığını doğrulamaz ve ayar değerlerini rapora taşımaz. Yorumları atlar fakat tam bir Apache/PHP yapılandırma ayrıştırıcısı değildir. Otomatik düzenleme yoktur. [PHP ayarları](https://www.php.net/manual/en/ini.core.php) · [PHP hata ayarları](https://www.php.net/manual/en/errorfunc.configuration.php).

## Güncel paket açığı kontrolü (CVE)

1. Hostingde PHP CLI ve cURL uzantısı olduğundan emin olun.
2. Tarama kökünde (örneğin public_html) bir `composer.lock` dosyası varsa aşağıdaki komutu özel dizinde çalıştırın:

```sh
cd /home/CPANEL_KULLANICI/php-security-scanner-private
php bin/advisories.php refresh --allow-network
```

3. Panele yeniden girip **Bilinen paket açıkları (OSV / CVE)** bölümünü açın. Paket/sürüm, duyuru kimliği, varsa CVE ve CISA KEV durumunu görebilirsiniz. JSON raporunda da yer alır.
4. Yeni duyurular için komutu günlük olarak yeniden çalıştırın. CLI sınırları: en fazla 300 farklı paket, her paket için en fazla 10 sayfa, 2.000 duyuru eşleşmesi; sınır aşımında mevcut önbellek korunur.
5. **Bilinen sömürü** ifadesi ilgili CVE'nin CISA KEV listesinde olduğunu gösterir. Açığın sizin sitenizde gerçekten sömürüldüğünü veya istismar edilebilir olduğunu kanıtlamaz. İlgili üreticinin güvenlik güncellemesini inceleyin. Listede olmayan CVE de önemli olabilir.

**Gizlilik ve kapsam:** Bu komut isteğe bağlıdır ve OSV'ye yalnızca kök Composer kilit dosyasındaki paket adı ve sürüm bilgilerini gönderir; özel paket adları da gönderilebilir. Bu bilgileri paylaşmak istemiyorsanız çalıştırmayın. CISA'dan genel KEV kataloğu indirilir. PHP kaynakları, site URL'si, erişim bilgileri veya dosya yolları API'ye gönderilmez. Web taraması ağ bağlantısı kurmaz. Yalnızca kök Composer kilit dosyasını kontrol eder (geliştirme paketleri dahil); kilitli sürümler gerçekten kurulu sürümden farklı olabilir. PHP yorumlayıcısı, işletim sistemi, el ile yüklenen eklentiler ve WordPress çekirdeği bu bölümün kapsamında değildir. Exploit/Metasploit modülü çalıştırmaz. Canlı API bağlantısı bu geliştirme ortamında doğrulanmamıştır.

Kaynaklar: [OSV API](https://google.github.io/osv.dev/post-v1-query/) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## PHP web shell kontrolü

| Kural | Önem | Anlamı |
|---|---|---|
| M006 | Orta | c99, Webr00t veya bypass-shell ile ilişkili şüpheli dosya adı |
| M007 | Orta | PHP içeriklerinde olası shell ismi göstergesi |
| M008 | Yüksek | Bir dosyada kod gizleme, çalıştırma ve istek girdisi göstergelerinin birlikte bulunması |
| M005 | Yüksek | Görsel uzantısında PHP kodu |
| M009 | Orta | Log benzeri dosyada PHP etiketi |
| M010 | Orta | Görsel dosya başlığı uzantıyla uyumlu değil |
| M011 | Orta | Beklenmeyen dosya türünde PHP etiketi |
| M012 | Orta | Şüpheli çift uzantı |

Log ve görsel kontrolleri yalnızca tanımlı tarama kökü altında, okunabilen ve boyut sınırını aşmayan dosyaları kapsar. Görselin dosya başlığı doğru olsa bile içerik ayrı olarak incelenir. Başlık kontrolü bir resim doğrulayıcı değildir; normal loglarda kod örnekleri ve hatalar yer alabilir. Site kökü dışındaki cPanel günlükleri otomatik olarak kapsanmaz.

Bunlar sezgisel göstergelerdir; belirli bir zararlı yazılım ailesinin kesin tespiti değildir. Normal dosyalar ve yorum satırları da eşleşebilir. Şüpheli dosyayı çalıştırmayın, güvenli bir kopyayla karşılaştırın ve hosting günlüklerini inceleyin. Tarayıcı hiçbir web shell örneği indirmez, çalıştırmaz veya otomatik silmez. [MITRE ATT&CK web shell savunma bağlamı](https://attack.mitre.org/techniques/T1505/003/).

## Yeni özellikler

- Tırnaksız .env erişim bilgileri için ek kontrol (K003).
- Doğrudan kullanıcı girdisiyle yapılan riskli dosya erişimi için ek kontrol (S006).
- Görsel uzantılı dosyalarda büyük/küçük harften bağımsız PHP açılış etiketi tespiti.
- Türkçe ve İngilizce bulgu açıklamaları.

## Kurulum

![cPanel kurulum dizinlerinin görsel şeması](docs/images/cpanel-kurulum.png)

[ZIP dosyasını indir](https://github.com/ceviroyun-hue/Ceviroyun/archive/refs/heads/main.zip). Telefonda GitHub uygulaması yerine tarayıcıdan bu bağlantıyı açabilirsiniz. cPanel Dosya Yöneticisi'nde arşivi **web kökü dışındaki** geçici bir klasörde açıp dosyaları aşağıdaki iki hedefe ayırın. İş bitince geçici arşivi kaldırın. Hostinginizin gerçek ev dizini /home2 gibi farklı bir yol olabilir; örneklerdeki yolları buna göre değiştirin.

1. cPanel → MultiPHP Manager bölümünden PHP 8.1 veya üzerini seçin. Güncel güvenlik desteği alan bir PHP sürümü tercih edin. HTTPS kullanın.
2. ZIP'i bilgisayarınızda açın. `public/` **içindeki** dosyaları sitenizin `public_html/scanner/` klasörüne yükleyin.
3. `private/` **içindeki** dosyaları `/home/CPANEL_KULLANICI/php-security-scanner-private/` klasörüne yükleyin. Bu klasör hiçbir web sitesinin belge kökü altında bulunmamalıdır. ZIP arşivinin tamamını public_html içine yüklemeyin.
4. cPanel Terminal'de aşağıdaki komutları çalıştırın. CPANEL_KULLANICI kısmını değiştirin:

```sh
cd /home/CPANEL_KULLANICI/php-security-scanner-private
chmod 700 .
php bin/install.php /home/CPANEL_KULLANICI/public_html admin
```

Komut rastgele bir şifre oluşturup yalnızca özetini config.php dosyasına yazar. Ekranda gösterilen şifreyi şifre yöneticinize kaydedin. GitHub veya sohbet ortamında paylaşmayın. Kurulu config varsa üzerine yazılmaz.

5. `https://SITENIZ/scanner/` adresini açın. Kullanıcı adınız ve oluşturulan şifreyle giriş yapın. Tarama başlatın. Şüpheli sonuçları inceleyin.

Terminal yoksa güvenilir ve PHP CLI kurulu bir bilgisayarda install.php çalıştırıp oluşturulan config.php dosyasındaki `scan_root` ve `exclude` yollarını hostingin gerçek yollarıyla değiştirin. config.php dosyasını özel klasöre 600 izinle yükleyin. Şifre özetini internet sitelerine göndermeyin.

Standart dizin yerleşimi dışında kurulum yapılırsa, hosting yöneticisi `PSS_PRIVATE_DIR` ortam değişkenini özel klasörün mutlak yoluna ayarlamalı; özel config dosyasındaki `exclude` listesine web paneli klasörü de eklenmelidir.

## Kullanım

![Giriş, tarama, bulgu inceleme ve JSON raporu iş akışı](docs/images/kullanim-akisi.png)

Bu görseller birer açıklayıcı şemadır, gerçek panel ekran görüntüsü değildir.

1. Telefon ya da bilgisayarda HTTPS ile kurduğunuz paneli açın.
2. Kurulumda seçtiğiniz kullanıcı adı ve üretilen parola ile giriş yapın.
3. **Tarama başlat** düğmesine basın. Sayfa sonuçları gösterene kadar bekleyin.
4. **Bulguları filtrele** menüsünden önce Yüksek, sonra Orta önem düzeyini inceleyin. Her dosya ve satırı güvenilir bir editörde kontrol edin.
5. **JSON indir** ile raporu cihazınıza kaydedin. Başkalarıyla paylaşmadan önce dosya adlarını ve yolları kontrol edin.
6. Dosyaların temiz olduğunu bağımsız olarak doğruladıysanız **Güvenilir referans kaydet** seçeneğini işaretleyip kaydedin. Bir sonraki tarama, yeni/değişen/kayıp dosyaları referans ile kıyaslar.

- **Tarama başlat:** Sabit yerel dizinde kural eşleşmeleri arar, hiçbir site dosyasını silmez veya değiştirmez.
- **Bulgular:** Yüksek, orta, bilgi düzeyinde incelenebilir. Kaynak satırı veya gizli anahtar değeri gösterilmez. Dosya adı ve satır numarası gösterilir.
- **Güvenilir referans:** Site dosyalarının temiz olduğunu bağımsız olarak doğruladıktan sonra kaydedin. Sonraki taramalarda SHA-256 özetleri karşılaştırılır. Mevcut referansın üzerine yazılır.
- **JSON indir:** Son raporu dışa aktarır. Raporları gizli tutun.
- **EN/TR:** Dil seçimi. **Çıkış yap:** Oturumu sonlandırır.

## Örnek bulgular nasıl okunur

![Gerçek yerel test raporundan oluşturulan görsel: 6 dosya, 5 bulgu](docs/images/tespit-raporu.png)

13 Aralık 2026 tarihinde, gerçek bir web sitesi yerine geçici ve çalıştırılmayan sentetik dosyalar ile PHP 8.1 CLI kullanılarak v1.2.0 taraması yapıldı. 6 ziyaret edilen/özeti alınan dosya, 5 bulgu (1 yüksek, 4 orta), 0 okuma hatası görüldü.

| Önem | Kural | Örnek dosya | Nasıl yorumlanır? |
|---|---|---|---|
| Yüksek | M005 | sample.png | Görselde PHP etiketi; dosyayı güvenli bir kopyayla karşılaştırın. |
| Orta | M006 / M007 | c99.php | Şüpheli dosya adı ve içerik göstergesi; gerçek zararlı yazılım kanıtı değildir. |
| Orta | M009 | error_log:2 | Log dosyasında PHP etiketi; içeriği ve günlük kaynağını inceleyin. |
| Orta | M010 | photo.jpg | Görsel dosya başlığıyla uzantısı uyuşmuyor; orijinali kontrol edin. |

Görsel, gerçek yerel rapor verisinin şematik sunumudur, panel ekran görüntüsü değildir. Bu sonuçlar gerçek müşteri sitesi veya gerçek saldırı bulgusu değildir. Örnek testi yeniden üretmek için proje dizininde `php tests/demo-report.php` çalıştırın. Test dosyalarını canlı hostinginize yüklemeyin.

## Sık karşılaşılan sorunlar

| Belirti | Çözüm |
|---|---|
| 403 HTTPS required | Paneli HTTPS ile açın; SSL ve PHP HTTPS ayarını hosting sağlayıcınızla kontrol edin. Güvenlik kontrolünü kaldırmayın. |
| 503 Installation unavailable | Özel dizinin konumunu, PHP sürümünü, config.php varlığını ve PHP dosya okuma yetkisini kontrol edin. |
| Tarama kısmi tamamlandı | Süre/dosya sınırlarını ve okuma izinlerini kontrol edin. Kısmi sonuç tüm siteyi kapsamaz. |
| Referans kaydedilemiyor | Sınır aşımı veya okuma hatalarını giderin; yalnızca tam tarama ve temizliği doğrulanmış dosyalarla referans oluşturun. |
| Parolamı unuttum | Hosting hesabınızı kullanarak özel config.php içindeki parola özetini güvenilir yerel PHP ortamında yenileyin. Eski raporları veya özel dosyaları web köküne taşımayın. |

## Komut satırı (CLI)

CLI kullanımı:

```sh
php bin/scan.php scan
php bin/scan.php baseline --trusted
```

Varsayılan sınırlar: 5.000 ziyaret edilen dosya, dosya başına 2 MiB, web taraması için 12 saniye. CLI en az 60 saniye tarama süresine izin verir. Özel config.php üzerinden sınırlar değiştirilebilir. Sembolik bağlantılar, özel hariç tutulan yollar, .git, vendor, node_modules, büyük dosyalar ve normal dosya olmayan girdiler atlanır. En fazla 2.000 bulgu listelenir; sınır dolduğunda yüksek önem düzeyindeki bulgular daha düşük önem düzeyindekilerin yerine öncelikli olarak tutulur. Sayaçlar tüm tespitleri içerir. Tamamlanan tarama bile atlanan dosyaları kapsamaz; kısmi taramada silinme çıkarımı yapılmaz. Referans, sadece başarıyla özeti alınmış dosyaları kapsar.

**Önemli:** Sezgisel statik analiz bulgusu bir güvenlik açığının veya zararlı yazılımın kesin kanıtı değildir. Yanlış pozitif ve yanlış negatif oluşabilir. Canlı saldırı yapmaz ve siteye uzaktan erişim denemez. Sunucuda hareket halindeki dosyalar değişebileceğinden tutarlı bir anlık görüntü garanti edilmez. Paylaşımlı ortamda yalnızca size ait veya tarama yetkinizin bulunduğu klasörleri tarayın. Özel klasörün güvenliği hosting hesabınıza bağlıdır; ele geçirilmiş bir işlem özel raporları da değiştirebilir.

Testler: [TEST-RESULTS.md](TEST-RESULTS.md). Lisans: MIT. Proje sahibi: ceviroyun-hue. [GitHub CI sonuçları](https://github.com/ceviroyun-hue/Ceviroyun/actions).

## Diğer GitHub projelerine entegrasyon

Kendi PHP deponuzda GitHub Actions veya Composer aracılığıyla tarayıcıyı
kullanabilirsiniz. cPanel kurulumu değişmez; Composer zorunlu değildir.
[GitHub Actions ve Composer entegrasyon rehberi](docs/integrations.md).
[GitHub Marketplace](https://github.com/marketplace/actions/ceviroyun-php-security-scanner) ve [Packagist](https://packagist.org/packages/ceviroyun-hue/php-security-scanner) yayınları aktiftir. Bağımsız haricî proje kullanımı henüz doğrulanmamıştır.

```sh
composer require --dev "ceviroyun-hue/php-security-scanner:1.4.0-beta.2"
php vendor/bin/pss-scan . --fail-on=high
```

[Gönüllü beta testleri ve katkı çağrısı](https://github.com/ceviroyun-hue/Ceviroyun/issues/3) — yalnızca yetkili test ortamlarında deneyin; gizli bilgi veya tam tarama raporu paylaşmayın.
