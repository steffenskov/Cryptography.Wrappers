# Want to see what's changed?

[Changelog](https://github.com/steffenskov/Cryptography.Wrappers/blob/main/CHANGELOG.md)

# Cryptography.Wrappers

A collection of wrappers for a variety of cryptography needs.
The wrappers are categorized by namespaces and currently contains:

```
│── Authentication
│   └── HMAC
│── Encryption
│   ├── Asymmetric
│   │   ├── MLKemHybrid
│   │   └── RSA
│   └── Symmetric
│       ├── AES
│       └── AESWithPassword
└── Hashing
    ├── MD5
    ├── PBKDF2
    ├── SHA1
    ├── SHA3_256
    ├── SHA3_384
    ├── SHA3_512
    ├── SHA256
    ├── SHA384
    └── SHA512
```

# Installation

I recommend using the NuGet package: [Cryptography.Wrappers](https://www.nuget.org/packages/Cryptography.Wrappers) however feel free to
clone the source instead if that suits your needs better.

# Encryption

When working with encryption, initially you'll need to determine if you need asymmetric or symmetric encryption. In case of asymmetric I'd recommend considering the MLKemHybrid approach, which is a rather
new [Post-quantum cryptography](https://en.wikipedia.org/wiki/Post-quantum_cryptography) (PQC) approach.
It mixes the [ML-KEM](https://en.wikipedia.org/wiki/ML-KEM) (also knows as "Kyber") key encapsulation mechanism with the [X25519](https://en.wikipedia.org/wiki/Curve25519) key agreement scheme as described
in [Post-Quantum Extended Diffie–Hellman](https://en.wikipedia.org/wiki/Post-Quantum_Extended_Diffie%E2%80%93Hellman) to generate a safe key to use with [AES](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) for the actual
encryption.

It's (as of writing) recommended to use a PQC approach rather than the older [RSA](https://en.wikipedia.org/wiki/RSA_cryptosystem) to be well-prepared for when Quantum compute becomes mainstream.

Both `RSA` and `MLKemHybrid` implement the same `IAsymmetricEncryption` interface, the example below uses ML-KEM, but you could just substitute in RSA, if you prefer to keep using RSA.

## Examples:

*Encrypt a file with AES:*

    var aes = new Cryptography.Wrappers.Encryption.Symmetric.AES();
    var key = aes.GenerateKey(); // Make sure to store the key somewhere for decryption later on
    
    var rawBytes = File.ReadAllBytes(filePath);
    var encrypted = aes.Encrypt(rawBytes, key);
    File.WriteAllBytes(encryptedFilePath, encrypted);

*Encrypt a string with AES, using a password as key:*

    var aes = new Cryptography.Wrappers.Encryption.Symmetric.AESWithPassword();
    var key = "My secret";
    
    var rawString = "Something nobody but me should read";
    var encryptedString = aes.Encrypt(rawString, Encoding.UTF8, key);
    
    // To decrypt:
    var decryptedString = aes.Decrypt(encryptedString, Encoding.UTF8, key);

*Encrypt a file with ML-KEM hybrid:*

    var mlKemHybrid = new Cryptography.Wrappers.Encryption.Asymmetric.MLKemHybrid();
    var keyPair = mlKemHybrid.GenerateKeyPair(); // Make sure to store the key pair, and keep the private key private.
    
    var rawBytes = File.ReadAllBytes(filePath);
    var encrypted = mlKemHybrid.Encrypt(rawBytes, keyPair);
    File.WriteAllBytes(encryptedFilePath, encrypted);
    
    // To decrypt
    mlKemHybrid.Decrypt(encrypted, keyPair);
    // or
    mlKemHybrid.Decrypt(encrypted, keyPair.PrivateKey);

# Hashing

There's a slight difference between the algorithms, as PBKDF2 is used for password hashing, with the rest not being suited for this.
For that reason the PBKDF2 implementation will automatically generate a cryptographically strong random salt for its hash.

All algorithms however implement the same interface which exposes just 3 methods:

- `string CreateHash(string input)`
- `bool ValidateHash(string input, string correctHash)`
- `bool IsThisAlgorithm(string correctHash)`

The hashes created are converted to Base64 strings and merged with the necessary data to verify them in the future.

## Examples:

*Create a hash value:*

    var hasher = new Cryptography.Wrappers.Hashing.MD5();
    var hashedValue = hasher.CreateHash("Hello world");

*Validate an existing hash value:*

    var hasher = new Cryptography.Wrappers.Hashing.MD5();
    var typedInput = "Hello world";
    string existingHash = GetExistingHashFromSomewhere();
    var isValid = hasher.ValidateHash(typedInput, existingHash);

**Word of caution:**
Do not validate hashes by creating a new hash from your input, and comparing it directly to your existing hash. This will FAIL when using PBKDF2 due to the random salt.

*Finally, a neat trick for validating existing hashes without knowing the algorithm:*

This one involves using a servicelocator/dependency injection tool of sorts, here I'm using my own library [Ckode.ServiceLocator](https://www.nuget.org/packages/Ckode.ServiceLocator)

    var serviceLocator = new ServiceLocator();
    string existingHash = GetExistingHashFromSomewhere();
    var hasher = serviceLocator.CreateInstance<IHashingAlgorithm>(hashAlgorithm => hashAlgorithim.IsThisAlgorithm(existingHash));
    var typedInput = "Hello world";
    var isValid = hasher.ValidateHash(typedInput, existingHash);

**Note:**
PBKDF2 does not implement the IHashingAlgorithm interface, but rather IPasswordHashingAlgorithm. The signature of the two interfaces is (currently) identical, but it may differ in the future.
Furthermore, this offers a slight amount of protection against improperly using a non-password suited hashing algorithm when using dependency injection/servicelocator.
