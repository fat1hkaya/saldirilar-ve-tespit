# Katkı rehberi

Bu repo, kurumsal SOC için önemli saldırıları **aynı şablonla** anlatır. Yeni bir bölüm eklerken aşağıdaki adımları izle.

## 1. Klasör yapısı

- Saldırılar kategori klasörlerine ayrılır: `01-web/`, `02-.../` vb.
- Her saldırı kendi klasöründe durur: `<kategori>/<sıra>-<kısa-ad>/` (ör. `01-web/001-sql-injection/`).
- Sıra numarası [ROADMAP.md](ROADMAP.md) ile aynı olmalı.

## 2. Şablon

- [templates/SALDIRI_SABLONU.md](templates/SALDIRI_SABLONU.md) dosyasını kopyala ve klasöre `README.md` olarak koy.
- Tüm başlıkları doldur; boş kalan başlık varsa nedenini yaz.
- MITRE ATT&CK teknik kimliğini (ör. T1190) mutlaka ekle.

## 3. Tespit kuralları

- Splunk sorgusu `splunk.spl`, Wazuh kuralı `wazuh.xml` dosyasında olmalı.
- Kuralı yazmadan önce örnek log (`ornek.log`) ekle ve kuralın bu log üzerinde gerçekten tetiklendiğini doğrula.
- Sorgularda gerçek kurum adı, IP, kullanıcı adı veya parola kullanma; örnek veriler kurgusal olmalı.

## 4. Yasal ve etik kurallar

- İçerik **savunma (blue team)** amaçlıdır.
- Saldırı adımları yalnızca sahibi olunan veya izin verilen lab ortamlarında (DVWA, Juice Shop, TryHackMe vb.) denenmelidir.
- Çalışır durumda istismar kodu (exploit) eklenmez; saldırı akışı tespiti anlamaya yetecek kadar anlatılır.

## 5. Commit ve PR

- Commit mesajı biçimi: `#<sıra> <Saldırı adı>: <ne değişti>` (ör. `#002 XSS: README ve splunk.spl`).
- Her saldırı için ayrı bir PR aç ve README'deki ilerleme tablosunu güncelle.
