# RustCrypto ML-DSA vendor kaydı

Kaynak crates.io `ml-dsa 0.1.2` arşivi. Doğrulanan SHA-256 `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c`. Arşivin içeriği `vendor/ml-dsa-0.1.2` altında tutulur. Apache-2.0 ve MIT lisansları ile mevcut bildirimler korunur. Core doğrudan sabit path bağımlılığı kullanır. Böylece Core başka bir Cargo workspace’i altında tüketildiğinde de yama seçimi kök workspace’in patch ayarına bağlı kalmaz. Ürünlerin Cargo.lock dosyaları geçiş sırasında ayrı güncellenmelidir.

Tek upstream kaynak farkı `src/signing.rs` içindeki aşağıdaki metottur.

```diff
+impl<P: MlDsaParams> ExpandedSigningKey<P> {
+    #[allow(missing_docs)]
+    pub fn expanded_t0_matches(&self) -> bool {
+        let product = &self.A_hat * &self.s1_hat;
+        let t = &product.ntt_inverse() + &self.s2;
+        let (_, expected_t0) = t.power2round();
+        self.t0.ct_eq(&expected_t0).into()
+    }
+}
```

Core mevcut uzunluk, katsayı, özet ve açık anahtar doğrulamalarını korur. Tam t0 karşılaştırması başarısızsa tipli `InvalidLegacyKey` döner. Geçerli BC vektörleri ve sentetik tek bit bozulmaları kilitli workspace koşumuna dahildir.

## Yerel upstream önerisi

Doğrulamalı genişletilmiş anahtar içe aktarma API’si, `A·s1+s2` ve `power2round` kullanarak kodlanan t0 ve türetilen açık t1 ilişkisini doğrulasın. Hata bağımlılığın tipli içe aktarma hatası üzerinden döndürülsün. Geçerli BC vektörleri ve tek bit değişiklikleri regresyon olarak korunsun. Bu taslak yalnız yerel inceleme içindir.
