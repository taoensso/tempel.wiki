# Overview

Since **v1.3**, Tempel's default `KeyChain` includes [⧉ post-quantum](https://en.wikipedia.org/wiki/Post-quantum_cryptography) (PQ) keys. These are designed to stay secure even against a future large-scale quantum computer, which could break classical public-key algorithms like RSA, DH, and X25519.

The main risk today is "**harvest now, decrypt later**". An attacker can record data encrypted with classical public keys now, and decrypt it if such a computer ever exists. This includes password- or symmetric-key-encrypted data recoverable through a classical backup key.

## What you get by default

| Operation (default `KeyChain`s)                                  | Keys used                                                         |
| ---------------------------------------------------------------- | ----------------------------------------------------------------- |
| `encrypt-with-1-keypair`, or `keychain-encrypt` with `:key-pub`  | Receiver's ML-KEM-768 + X25519 hybrid                             |
| `sign`                                                           | Signer's ML-DSA-65 + Ed25519 hybrid                               |
| `encrypt-signed-with-2-keypairs`                                 | Receiver's encryption hybrid, sender's signing hybrid, sender's encryption hybrid (for sender's copy) |
| `encrypt-with-2-keypairs`                                        | Both parties' DH-3072 (**classical only**)                        |

The default encryption key (`:ml-kem-768-x25519`) is a **hybrid** designed to preserve confidentiality while *either* ML-KEM-768 or X25519 holds. This keeps X25519 as a safeguard while ML-KEM and its implementations are still young.

The default signing key (`:ml-dsa-65-ed25519`) is a hybrid for the same reason. With a trusted hybrid public key, verification requires **both** the ML-DSA-65 and Ed25519 signatures to pass. Note that `:require-pq?` also accepts pure ML-DSA signatures.

Data encrypted for an ML-KEM key (the receiver's, or in signed encryption the sender's copy) always uses a 256-bit AEAD cipher (AES-256-GCM, or ChaCha20-Poly1305 if requested) and an embedded HMAC. An ML-KEM `:backup-key` on other data (e.g. password-encrypted) applies the cipher rule to its own key wrap only. AES-256-GCM is now the default cipher for everything.

## JVM requirements

ML-KEM and ML-DSA need a JVM that provides them and reads their compact "seed" private-key format: OpenJDK **17.0.21+**, **21.0.13+**, **25.0.4+**, **26.0.2+**, or **27+** (incl. vendor builds based on these, e.g. Corretto).

Older PQ-capable builds (24, 25.0.0–25.0.3, 26.0.0–26.0.1) can't read seed-format keys written by newer ones, so Tempel refuses PQ keys there rather than let two JVMs disagree about a `KeyChain`.

Tempel throws if it can't create PQ keys. It never silently substitutes classical keys. Before deploying, test with your actual JVMs and security providers. Generate and encrypt a disposable `KeyChain` on each writer, reload it on each reader, then use the reloaded keys to encrypt/decrypt and sign/verify. Test backup recovery too.

## Algorithms

| Key algo                       | Use                 | Public key  | Per-message cost        |
| ------------------------------ | ------------------- | ----------- | ----------------------- |
| `:ml-kem-768-x25519` (default) | Encryption (hybrid) | 1,216 bytes | 1,160 bytes wrapped key |
| `:ml-kem-768`                  | Encryption          | 1,184 bytes | 1,128 bytes wrapped key |
| `:ml-kem-1024`                 | Encryption          | 1,568 bytes | 1,608 bytes wrapped key |
| `:ml-dsa-65-ed25519` (default) | Signing (hybrid)    | 1,984 bytes | 3,373 bytes signature   |
| `:ml-dsa-65`                   | Signing             | 1,952 bytes | 3,309 bytes signature   |
| `:ml-dsa-87`                   | Signing             | 2,592 bytes | 4,627 bytes signature   |

For comparison, an `:rsa-3072` wrapped key or signature is 384 bytes. `:ml-kem-1024` and `:ml-dsa-87` give a larger security margin (NIST category 5, vs 3 for the others), but aren't hybrid.

## KeyChain recipes

Keys are added in order, each with top priority, so later keys are preferred for writing:

```clojure
;; Default: symmetric key, DH-3072, ML-KEM-768 + X25519 hybrid, ML-DSA-65 + Ed25519 hybrid
(tempel/keychain)

;; Classical only (the v1.2 default), e.g. for older JVMs or Tempel readers
(tempel/keychain {:asymmetric-keypairs [:rsa-3072 :dh-3072]})

;; Without (classical) `encrypt-with-2-keypairs` support
(tempel/keychain {:asymmetric-keypairs [:ml-kem-768-x25519 :ml-dsa-65-ed25519]})

;; Larger PQ margin, without the hybrids
(tempel/keychain {:asymmetric-keypairs [:dh-3072 :ml-kem-1024 :ml-dsa-87]})
```

You can also set `:asymmetric-keypairs` in `*config*` for all new `KeyChain`s.

## Requiring post-quantum keys

With `:require-pq?` true, **every public-key encryption or signature** involved in an operation must use a PQ key, otherwise Tempel throws. This includes any backup or sender copy, and applies both when writing and when reading. `encrypt-with-2-keypairs` always throws, since it's classical only.

- Set it in `*config*` to enforce it everywhere, or pass it as a call option.
- To read older classical data with it set in `*config*`, pass `{:require-pq? false}` for that call.
- **A classical backup copy counts, even if you don't use it.** So `keychain-decrypt` throws for a user whose stored `KeyChain` has a classical `:backup-key`, even with the right password. Don't set this in `*config*` until all such `KeyChain`s and data have been [migrated](#migrating-existing-keychains-and-data), or pass `{:require-pq? false}` when reading them.

See the [`*config*` docstring](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#*config*) for details.

## Migrating existing KeyChains and data

1. **Upgrade readers first**, including recovery tools. Each needs v1.3 on a [PQ-capable JVM](#jvm-requirements) before any `KeyChain` gets PQ keys. During a rolling deploy, use the [classical recipe](#keychain-recipes) for new chains until steps 1 and 2 are complete. Pass it to `keychain` per call. Setting it in `*config*` would also stop `keychain-add-missing-recommended-keys` from adding PQ keys by default.

   **Rolling back to v1.2?** Even with classical keys, check PBKDF2 settings. v1.2 can't read new writes at `:ref-2000-msecs` or higher (`keychain-decrypt` can return nil even with the right password). Its `:pbkdf-nwf-max` at `:ref-1000-msecs` or below rejects even the new default. Keep writes within the oldest reader's limits until rollback is off the table. For example, `{:pbkdf-algo :pbkdf2-hmac-sha-256-v1, :pbkdf-nwf 554}` is v1.2's `:ref-1000-msecs`.

2. **Upgrade backup `KeyChain`s** (e.g. an admin's). Save the upgraded private chain, update any offline copies, and test recovery with the reloaded chain **before** pinning its new public keys. Older copies can't recover anything saved with the new keys. The upgraded chain can still recover older data.

   For an ML-KEM receiver, any backup must use ML-KEM at least as strong, hybrid for hybrid. If an admin already has a pure ML-KEM keypair, the upgrade helper won't add a hybrid. Add one for default receivers with `(tempel/keychain-add-asymmetric-keypair keychain :ml-kem-768-x25519)`.

   **Storing a `KeyChain` with a password or symmetric key still allows a classical backup**, even if the chain contains PQ private keys. Use `:require-pq? true` when saving to require that any backup uses ML-KEM.

3. **Upgrade owners' `KeyChain`s**, e.g. at login. For a direct upgrade from v1.2 defaults with an admin backup, add the recommended keys and rotate the symmetric key once. Include the password, any existing `:ba-akm`, `:ba-content` and `:ba-aad`, and any custom options like `:pbkdf-nwf` in `save-opts`. None of these carry over by themselves. Save the private chain before publishing its public keys over an authenticated channel.

   ```clojure
   (let [{:keys [keychain changed?]}
         (tempel/keychain-add-missing-recommended-keys owner-keychain {:return :map})
         kc (if changed? (tempel/keychain-add-symmetric-key keychain :random) keychain)]
     (when changed?
       (save! (tempel/keychain-encrypt kc
                (assoc save-opts :backup-key admin-public-keychain :require-pq? true))))
     (publish! (tempel/keychain-freeze-public kc))
     kc)
   ```

   Have `save!` verify that the chain reloads successfully before returning. If logins can overlap, make sure only one upgrade is saved and published. Make publishing idempotent so a later login retries a failed publish.

   **Upgrading in stages?** Track backup changes and key rotation separately. `changed?` only tells you whether the helper added keys. A chain may already have all recommended keys and still need saving with a new backup. If any keys (even PQ keys) were previously recoverable through a classical backup, rotate those keys for future use. Keep old keys for reading.

4. **Refresh stored public `KeyChain`s**, then decide which signatures to accept. An upgraded owner normally signs with a new key. Anyone with only the old public `KeyChain` can't verify that (`signed` throws), and can still only encrypt to the owner's classical keys.

   A public `KeyChain` still accepts its old classical signatures. Once all your signers have upgraded, verify with `{:require-pq? true}` (use `{:require-pq? false}` for historical classical signatures).

5. **Re-encrypt retained data** you want protected: data written with classical public keys stays classical. Decrypt and re-encrypt it under the new keys, verifying the result before retiring old keys. Copies an attacker has *already recorded* keep their original protection, and nothing can change that. For the same reason, rewrapping an old shared symmetric key under a PQ key doesn't help: recorded copies of the old wrap still reveal it. Generate a fresh key instead, and re-encrypt retained data under it.

## Mixed fleets and gotchas

- **A `KeyChain` with PQ keys can't be loaded at all** on a JVM without PQ support, or by Tempel < v1.3. Not even its classical or public keys, and not even via `public-data` on an encrypted `KeyChain`.

- **Key selection** uses the highest-priority suitable key. The upgrade helper preserves ids. A classical key already ranked above a PQ key stays preferred unless you require PQ. Private-only entries move below new classical replacements of the same algorithm.

- **Signing** with a pinned `:sig-algo` (e.g. RSA-PSS) throws if it doesn't match the selected key. Omit it to follow the key's default, or supply a matching key.

- **Signed encryption** to an ML-KEM receiver applies the same rules to the sender's copy as to backups. A hybrid receiver needs a hybrid key for the sender's copy too. If the sender lacks a suitable key, pass `:sender-readable? false` to omit that copy. To keep reading messages from `encrypt-signed-with-2-keypairs`, keep old encryption keypairs (both halves) and old **public** signing keys at lower priority. Receivers need the sender's old public signing keys too, and backup recovery needs the old public keys of both.

- **GraalVM native-image**: the GraalVM that **builds** the image must be based on a [qualifying JDK](#jvm-requirements), e.g. Oracle GraalVM 25.0.4+ or GraalVM Community 25.2+ (the Community 25.0.x line ended at 25.0.2, which doesn't qualify).

## Storage sizes

v1.3 defaults make stored output **bigger**, which can break fixed-width database columns. These JDK 27 measurements in bytes (empty content) are examples. Check actual sizes with your providers, key ids and retained keys before setting limits.

| Output                                                    | Classical `[:rsa-3072 :dh-3072]` | v1.3 default |
| --------------------------------------------------------- | -------------------------------- | ------------ |
| Detached signature (`sign` with `:embed-content? false`)  | 400                              | 3,389        |
| Public `KeyChain` (`keychain-freeze-public`)              | ~1,260                           | ~4,050       |
| Password-encrypted `KeyChain`                             | ~3,680                           | ~4,920       |
| `encrypt-with-1-keypair` overhead                         | 470                              | 1,246        |
| `encrypt-signed-with-2-keypairs` overhead                 | 1,383                            | 5,924        |

- A v1.2 default `KeyChain` upgraded as above keeps its old keys (~4,480 bytes public, ~7,190 password-encrypted before adding the backup).
- Allow for your content, AAD and their length fields.
- A `:backup-key` adds another key wrap (~1.3 KB with the default hybrid key).
- `:sender-readable? false` saves ~1.2 KB on signed encryption.
