# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-19

### Fixed

- Changed how the ML-KEM Hybrid encryption result is serialized internally to byte[] to ensure deterministic endianness.

## [1.0.0] - 2026-12-19

### Added

- First version of this library. it combines the, now obsolete, [Ckode.Encryption](https://www.nuget.org/packages/Ckode.Encryption) and [Ckode.Hashing](https://www.nuget.org/packages/Ckode.Hashing)
- Support for ML-KEM Hybrid encryption via the `MLKemHybrid` class, it utilizes ML-KEM plus X25519 key derivation alongside AES encryption to create Post Quantum safe asymmetric encryption and should be considered in favor of RSA.
- Support for SHA3-256, -384 and -512 hashing.
- Support for Optimal asymmetric encryption padding in PBKDF2