# Stade Core

Deneysel Rust SDK. Bu çalışma bağımsız güvenlik denetiminden geçmedi.

İlk profil, StaDesk'in v1 wire biçimi, kimlik türetmesi, el sıkışması ve oturum çerçeve düzenini korur. Taşıma, erişim kapısı, rendezvous, relay ve sunucu sahiplik işlemleri ürün katmanındadır.

Çekirdek, StaDesk `fc53314271250088fc97e03cf0b409822dfd64f2` commit'indeki `crates/stadesk-core` kaynaklarından başlatıldı. Orijinal GPL-3.0-only lisans metni korunur. Kaynak kökeni, proje çalışma alanındaki `LICENSE_PROVENANCE_REPORT.md` raporunda kayıtlıdır.

```sh
cargo test --workspace --locked
```

Kotlin ve Swift bağlamaları ile ürün entegrasyonları ayrı aşamalardır.

## Genişletilmiş anahtar içe aktarma

`LegacyMlDsa65` ve `LegacyMlKem768` mevcut, bütünlüğü doğrulanmış yerel depolama biçimleri içindir. Çağıran taraf güvenilir depodan gelen mevcut açık anahtarı ayrıca verir. İçe aktarma anahtar eşliğini sınar. ML-DSA imzaları geri verilmeden önce mevcut açık anahtarla doğrulanır. ML-KEM, tutarlılık için kapsülleme ve kapsülden çıkarma yapar. Geçerli uzunluktaki bir ML-KEM şifreli metni için standart örtük reddetme geçerlidir. Protokol, elde edilen sırdan türettiği kanalı ayrıca doğrulamalıdır. Genişletilmiş anahtarlar tohuma çevrilmez.

ML-DSA için paketlenmiş katsayı aralığı kontrol edilir. RustCrypto'nun genişletilmiş imzalama anahtarı içe aktarma API'si deprecated ve bozuk girdi için panik olasılığını belgeliyor. Bu deneysel API, ağ girdisi veya bütünlüğü doğrulanmamış dosya için uygun kabul edilmez. Ürünlere uygulanmadan önce bağımsız inceleme gerekir.

## Yerel UniFFI bağlamaları

`experimental/uniffi-bindings` dalı, UniFFI 0.31.0 ile StaDesk v1 kimlik üretimini ve Apple Keychain'den açmayı nesne handle'ı üzerinden sunar. FFI üzerinden ham tohum alınmaz. Uygulama imzaları ayrı bir alan etiketi kullanır. BLAKE2b-256 ve uygulama mesajı girdileri 1 MiB ile sınırlıdır. Rust'ın doğrudan sahip olduğu tohum ve Keychain veri tamponlarında sıfırlama kullanılır. İşletim sistemi veya bağımlılık içindeki kopyaların silindiği doğrulanmadı. Apple dışındaki platformlarda kalıcı FFI saklama açık bir hata döndürür.

```sh
sh tools/build-swift-package.sh
sh tools/build-swift-smoke.sh host
sh tools/build-swift-smoke.sh device
sh tools/build-swift-smoke.sh simulator
sh tools/build-kotlin-bindings.sh
python3 tools/run-kotlin-smoke.py
```

Apple Silicon macOS, iOS cihaz ve iOS Simulator arşivleri `target/apple/StadeCore` paketine gider. Paket, XCFramework ile üretilen Swift kaynağını ve GPL lisans metnini içerir. Simülatör smoke uygulaması, yerel Swift Package’ı Xcode üzerinden bağlar ve `target/apple/simulator-xcode/Build/Products/Release-iphonesimulator/StadeCoreSmoke.app` konumuna derlenir.

Kotlin smoke, JDK 17, Python 3.10+ ve Gradle önbelleğinde Kotlin 2.0.21 ile JNA 5.14.0 kullanır. `JAVA_HOME` JDK 17'yi göstermelidir. Geçerli bağımlılık ve simülatör çalıştırma komutları çalışma alanındaki `RUN_EXTERNAL_TESTS.md` dosyasındadır. Çıktılar deneysel yerel kullanım içindir.
