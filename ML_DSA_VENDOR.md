# Vendored RustCrypto ML-DSA

The source is the crates.io `ml-dsa 0.1.2` archive, verified SHA-256 `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c`. Its contents are kept under `vendor/ml-dsa-0.1.2`. The Apache-2.0 and MIT licenses and all existing notices are preserved. Stade Core depends on it through a fixed path dependency, so the choice of the patched crate does not depend on the `[patch]` settings of a root workspace when Stade Core is consumed from another Cargo workspace.

The only difference from the upstream source is the following method in `src/signing.rs`:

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

Stade Core keeps its existing length, coefficient-range, digest and public-key checks. If the full t0 comparison fails, it returns the typed `InvalidLegacyKey` error. Valid BouncyCastle vectors and synthetic single-bit corruptions are part of the locked workspace test run.

## Proposed upstream change

An expanded signing-key import API with validation should check the relation between the encoded t0 and the derived public t1 using `A·s1 + s2` and `power2round`. Failures should be reported through the dependency's typed import error. Valid BouncyCastle vectors and single-bit changes should be kept as regression tests.
