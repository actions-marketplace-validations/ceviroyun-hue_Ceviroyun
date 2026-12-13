# PHP Security Scanner – Türkçe rehber

PHP 8.1+, cPanel ve paylaşımlı hosting için kendi sunucunuzda çalışan salt okunur güvenlik inceleme aracı. Veritabanı, Composer, API veya dış ağ bağlantısı gerekmez.

**Sürüm:** 1.1.0 · **Proje sahibi:** [ceviroyun-hue](https://github.com/ceviroyun-hue) · MIT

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

13 Aralık 2026 tarihinde, gerçek siteler yerine geçici ve çalıştırılmayan sentetik test dosyaları üzerinde PHP 8.1 CLI ile uygulamanın panel akışı çalıştırıldı. Çıktıda 5 ziyaret edilen/özeti alınan dosya, 4 bulgu (2 yüksek, 2 orta), 1 atlanan girdi ve 0 okuma hatası görüldü.

| Önem | Kural | Örnek dosya | Nasıl yorumlanır? |
|---|---|---|---|
| Yüksek | M005 | demo-image.jpg | Görsel uzantılı dosyada PHP etiketi var; içeriğini güvenilir bir kopyayla karşılaştırın. |
| Yüksek | S001 | demo-settings.php:2 | SQL oluşturma biçimi incelenmeli; parametreli sorgu kullanımı kontrol edilmeli. |
| Orta | K003 | .env.example:1 | Olası erişim bilgisi; gerçek bir sır olup olmadığını doğrulayın. |
| Orta | S002 | demo-search.php:2 | Kullanıcı girdisinin çıktıdaki kaçış/bağlam kontrolünü inceleyin. |

Bu sonuçlar örnektir, gerçek müşteri sitesi veya gerçek saldırı bulgusu değildir. Kural eşleşmesi kesin açık kanıtı değildir. Örnek test dosyalarını canlı hostinginize yüklemeyin.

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

Varsayılan sınırlar: 5.000 ziyaret edilen dosya, dosya başına 2 MiB, web taraması için 12 saniye. CLI en az 60 saniye tarama süresine izin verir. Özel config.php üzerinden sınırlar değiştirilebilir. Sembolik bağlantılar, özel hariç tutulan yollar, .git, vendor, node_modules, büyük dosyalar ve normal dosya olmayan girdiler atlanır. En fazla 2.000 bulgu listelenir. Tamamlanan tarama bile atlanan dosyaları kapsamaz; kısmi taramada silinme çıkarımı yapılmaz. Referans, sadece başarıyla özeti alınmış dosyaları kapsar.

**Önemli:** Sezgisel statik analiz bulgusu bir güvenlik açığının veya zararlı yazılımın kesin kanıtı değildir. Yanlış pozitif ve yanlış negatif oluşabilir. Canlı saldırı yapmaz ve siteye uzaktan erişim denemez. Sunucuda hareket halindeki dosyalar değişebileceğinden tutarlı bir anlık görüntü garanti edilmez. Paylaşımlı ortamda yalnızca size ait veya tarama yetkinizin bulunduğu klasörleri tarayın. Özel klasörün güvenliği hosting hesabınıza bağlıdır; ele geçirilmiş bir işlem özel raporları da değiştirebilir.

Testler: [TEST-RESULTS.md](TEST-RESULTS.md). Lisans: MIT. Proje sahibi: ceviroyun-hue. [GitHub CI sonuçları](https://github.com/ceviroyun-hue/Ceviroyun/actions).
