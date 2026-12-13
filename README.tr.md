# PHP Security Scanner – Türkçe rehber

PHP 8.1+, cPanel ve paylaşımlı hosting için kendi sunucunuzda çalışan salt okunur güvenlik inceleme aracı. Veritabanı, Composer, API veya dış ağ bağlantısı gerekmez.

**Sürüm:** 1.1.0 · **Proje sahibi:** [ceviroyun-hue](https://github.com/ceviroyun-hue) · MIT

## Yeni özellikler

- Tırnaksız .env erişim bilgileri için ek kontrol (K003).
- Doğrudan kullanıcı girdisiyle yapılan riskli dosya erişimi için ek kontrol (S006).
- Görsel uzantılı dosyalarda büyük/küçük harften bağımsız PHP açılış etiketi tespiti.
- Türkçe ve İngilizce bulgu açıklamaları.

## Kurulum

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

- **Tarama başlat:** Sabit yerel dizinde kural eşleşmeleri arar, hiçbir site dosyasını silmez veya değiştirmez.
- **Bulgular:** Yüksek, orta, bilgi düzeyinde incelenebilir. Kaynak satırı veya gizli anahtar değeri gösterilmez. Dosya adı ve satır numarası gösterilir.
- **Güvenilir referans:** Site dosyalarının temiz olduğunu bağımsız olarak doğruladıktan sonra kaydedin. Sonraki taramalarda SHA-256 özetleri karşılaştırılır. Mevcut referansın üzerine yazılır.
- **JSON indir:** Son raporu dışa aktarır. Raporları gizli tutun.
- **EN/TR:** Dil seçimi. **Çıkış yap:** Oturumu sonlandırır.

CLI kullanımı:

```sh
php bin/scan.php scan
php bin/scan.php baseline --trusted
```

Varsayılan sınırlar: 5.000 ziyaret edilen dosya, dosya başına 2 MiB, web taraması için 12 saniye. CLI en az 60 saniye tarama süresine izin verir. Özel config.php üzerinden sınırlar değiştirilebilir. Sembolik bağlantılar, özel hariç tutulan yollar, .git, vendor, node_modules, büyük dosyalar ve normal dosya olmayan girdiler atlanır. En fazla 2.000 bulgu listelenir. Tamamlanan tarama bile atlanan dosyaları kapsamaz; kısmi taramada silinme çıkarımı yapılmaz. Referans, sadece başarıyla özeti alınmış dosyaları kapsar.

**Önemli:** Sezgisel statik analiz bulgusu bir güvenlik açığının veya zararlı yazılımın kesin kanıtı değildir. Yanlış pozitif ve yanlış negatif oluşabilir. Canlı saldırı yapmaz ve siteye uzaktan erişim denemez. Sunucuda hareket halindeki dosyalar değişebileceğinden tutarlı bir anlık görüntü garanti edilmez. Paylaşımlı ortamda yalnızca size ait veya tarama yetkinizin bulunduğu klasörleri tarayın. Özel klasörün güvenliği hosting hesabınıza bağlıdır; ele geçirilmiş bir işlem özel raporları da değiştirebilir.

Testler: [TEST-RESULTS.md](TEST-RESULTS.md). Lisans: MIT. Proje sahibi: ceviroyun-hue. [GitHub CI sonuçları](https://github.com/ceviroyun-hue/Ceviroyun/actions).
