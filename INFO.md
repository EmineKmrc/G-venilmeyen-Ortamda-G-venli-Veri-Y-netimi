# INFO

## Projenin Amacı
Bu proje, güvenilmeyen bir ortamda hassas verilerin güvenli biçimde işlenmesi, saklanması ve doğrulanabilir şekilde geri sunulması amacıyla geliştirilmiş web tabanlı bir sistemdir.

Projede aşağıdaki güvenlik hedefleri esas alınmıştır:
- Hassas kullanıcı girişlerinin uygulama katmanına geçmeden önce doğrulanması
- Verilerin modern kriptografik yöntemlerle şifrelenerek saklanması
- Veri bütünlüğünün ve veri kaynağının doğrulanabilir hâle getirilmesi
- Yetkisiz erişimin engellenmesi

## Proje Kapsamı ve Mimari
- Platform: Web
- Ön yüz: React + Vite
- Arka uç: FastAPI
- Veri saklama: SQLite
- Dağıtım: Docker Compose

Temel klasör ve dosya yerleşimi:
- Ön yüz uygulaması: frontend/src
- Arka uç API ve güvenlik bileşenleri: backend/app
- Konteyner orkestrasyonu: docker-compose.yml

## Teknik Bileşenler ve Güvenlik Yaklaşımı

### 1) Kimlik Doğrulama ve Yetkilendirme
Sistem, kullanıcı kayıt ve giriş akışı içerir. Parolalar açık metin olarak tutulmaz; Argon2 ile hashlenir. Başarılı giriş sonrasında kullanıcıya süreli JWT verilir. Korumalı uç noktalar yalnızca geçerli bearer token ile erişilebilir durumdadır.

Uygulanan dosyalar:
- backend/app/security.py
- backend/app/main.py
- backend/app/store.py

### 2) Regex Tabanlı Hassas Veri Doğrulama
Proje, istenen en az 5 hassas alanı doğrular:
- IBAN
- Kredi kartı numarası
- E-posta
- T.C. Kimlik No
- Telefon

Sadece biçim doğrulamasıyla yetinilmemiştir:
- Kredi kartı için Luhn algoritması uygulanmıştır.
- T.C. Kimlik No için checksum kuralları uygulanmıştır.

Uygulanan dosyalar:
- backend/app/validators.py
- backend/app/schemas.py
- backend/app/main.py

### 3) Simetrik Şifreleme
Veri şifreleme katmanında AES-256-GCM kullanılmaktadır. Passphrase ile yapılan şifreleme işlemlerinde anahtar, scrypt + salt ile türetilir. Güvenli kayıt akışında ise her kayıt için rastgele 32 byte veri anahtarı kullanılır.

Uygulanan dosyalar:
- backend/app/crypto.py
- backend/app/schemas.py
- backend/app/main.py

### 4) Asimetrik Şifreleme ve İmza
Her kullanıcı için RSA-3072 anahtar çifti üretilir. Simetrik veri anahtarı, RSA-OAEP (SHA-256) ile şifrelenerek saklanır. Şifreli kayıt zarfının özeti, RSA-PSS ile imzalanır ve doğrulanır.

Uygulanan dosyalar:
- backend/app/crypto.py
- backend/app/main.py
- backend/app/store.py

### 5) Özet Alma ve Bütünlük Kontrolü
Şifreli veri zarfı için SHA-256 özeti üretilir. Kayıt okunurken özet yeniden hesaplanır ve imza doğrulaması yapılır. Bütünlük veya imza doğrulaması başarısız olursa kayıt çözülmez.

Uygulanan dosyalar:
- backend/app/crypto.py
- backend/app/main.py

### 6) Kalıcı ve Güvenli Saklama
Geliştirme prototipi aşamasındaki bellek içi saklama yapısı kaldırılmış, yerine SQLite tabanlı kalıcı kayıt yapısı eklenmiştir. Hassas içerik düz metin olarak değil, şifreli payload biçiminde saklanır.

Uygulanan dosyalar:
- backend/app/store.py
- backend/app/config.py
- docker-compose.yml

## Dönem Projesi İsterleri ile Eşleştirme

### A) Veri Doğrulama ve Sınıflandırma (Regex)
Karşılanma durumu: Karşılanıyor.
- En az 5 hassas veri alanı için regex doğrulaması vardır.
- Kredi kartı ve T.C. Kimlik No için ilave algoritmik kontroller eklenmiştir.

Dosya konumları:
- backend/app/validators.py
- backend/app/schemas.py
- backend/app/main.py

### B) Simetrik Şifreleme
Karşılanma durumu: Karşılanıyor.
- AES-256-GCM uygulanmıştır.
- Passphrase için en az 14 karakter sınırı tanımlanmıştır.
- scrypt tabanlı anahtar türetme kullanılmaktadır.

Dosya konumları:
- backend/app/crypto.py
- backend/app/schemas.py
- backend/app/main.py

### C) Asimetrik Şifreleme (Anahtar Değişimi ve Kimlik Doğrulama)
Karşılanma durumu: Karşılanıyor.
- Simetrik anahtar sarma için RSA-OAEP kullanılmıştır.
- Veri kaynağının doğrulanması için RSA-PSS imza/doğrulama uygulanmıştır.

Dosya konumları:
- backend/app/crypto.py
- backend/app/main.py
- backend/app/store.py

### D) Özet Fonksiyonları ve Parola Güvenliği
Karşılanma durumu: Karşılanıyor.
- SHA-256 ile bütünlük özeti alınmaktadır.
- Parolalar Argon2 ile hashlenerek saklanmaktadır.

Dosya konumları:
- backend/app/crypto.py
- backend/app/security.py
- backend/app/main.py

### E) Teknik Doğruluk ve Orta Seviye Güvenlik
Karşılanma durumu: Karşılanıyor.
- AES-GCM, RSA-OAEP, RSA-PSS, SHA-256, Argon2 ve JWT birlikte kullanılmıştır.
- Güvenlik mekanizmaları yalnızca gösterim uçlarına değil, güvenli kayıt iş akışına entegre edilmiştir.

Dosya konumları:
- backend/app/main.py
- backend/app/security.py
- backend/app/crypto.py
- backend/app/store.py

## Uçtan Uca API Akış Özeti
1. Kullanıcı kayıt olur; parola hashlenir ve kullanıcıya özgü RSA anahtar çifti üretilir.
2. Kullanıcı giriş yapar ve JWT alır.
3. Güvenli kayıt oluşturulurken hassas alanlar regex ve checksum kontrollerinden geçirilir.
4. İçerik AES-256-GCM ile şifrelenir.
5. AES veri anahtarı RSA-OAEP ile şifrelenir.
6. Şifreli zarfın SHA-256 özeti alınır ve RSA-PSS ile imzalanır.
7. Kayıt okunurken özet ve imza doğrulaması yapılır; doğrulama başarılıysa veri çözülür.

## Önemli Notlar
- APP_SECRET üretim ortamında uzun ve rastgele bir değer olmalıdır.
- Bu çalışma eğitim amaçlıdır. Üretim için HSM/KMS entegrasyonu, detaylı denetim kayıtları ve anahtar rotasyonu önerilir.

İlgili dosyalar:
- README.md
- docker-compose.yml
- backend/requirements.txt
- frontend/src/App.jsx
- frontend/src/api.js

## Son Aşama: Projeyi Çalıştırma Adımları

### Ön Gereksinimler
- Docker
- Docker Compose

### Adım Adım Kurulum ve Çalıştırma
1. Proje kök dizinine geçin.
2. Aşağıdaki komutla servisleri derleyip başlatın:

	 docker compose up -d --build

3. Uygulama adreslerini açın:
- Ön yüz: http://localhost:5173
- API dokümantasyonu (Swagger): http://localhost:8000/docs

### Servis Durumunu Kontrol Etme
- Çalışan konteynerleri listeleme:

	docker compose ps

- Logları izleme:

	docker compose logs -f

### Servisleri Durdurma
- Servisleri durdurma:

	docker compose down

### Not
Kod değişikliği sonrası backend ve frontend tarafındaki güncellemelerin kesin biçimde yansıması için aşağıdaki komut önerilir:

docker compose up -d --build
