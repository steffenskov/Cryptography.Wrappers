# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0]

### Added

- Added the `ECDsa` class, which wraps the built-in ECDSA implementation for signing and verification of signed data.
- Added the `MLDsa` class, which wraps the built-in ML-DSA implementation for signing and verification of signed data in a Post Quantum safe manner.
- Added the `MLDsaHybrid` class, which wraps both `MLDsa` and `ECDsa` for a similar setup to the `MLKemHybrid` for encryption. This approach should be safe from both regular attacks (The ECDSA part) and Quantum based attacks (the ML-DSA
  part)

### Changed

- Moved the `HMAC` class into the namespace `Cryptography.Wrappers.Signing.Symmetric` as it somewhat serves a similar purpose to the new `MLDsa` found in `Cryptography.Wrappers.Signing.Asymmetric`.
- Changed the return type from `Verify` methods on the `HMAC` class to `SigningVerificationResult<T>`
- Changed namespace of the `AsymmetricKeyPair` class as it's now used across both the `Encryption` and `Signing` namespace.

## [1.0.1] - 2026-12-19

### Fixed

- Changed how the ML-KEM Hybrid encryption result is serialized internally to byte[] to ensure deterministic endianness.

## [1.0.0] - 2026-12-19

### Added

- First version of this library. it combines the, now obsolete, [Ckode.Encryption](https://www.nuget.org/packages/Ckode.Encryption) and [Ckode.Hashing](https://www.nuget.org/packages/Ckode.Hashing)
- Support for ML-KEM Hybrid encryption via the `MLKemHybrid` class, it utilizes ML-KEM plus X25519 key derivation alongside AES encryption to create Post Quantum safe asymmetric encryption and should be considered in favor of RSA. This is
  the same approach as [Post-Quantum Extended Diffie–Hellman](https://en.wikipedia.org/wiki/Post-Quantum_Extended_Diffie%E2%80%93Hellman)
- Support for SHA3-256, -384 and -512 hashing.
- Support for Optimal asymmetric encryption padding in PBKDF2