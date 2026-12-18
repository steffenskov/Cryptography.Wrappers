# Want to see what's changed?

[Changelog](https://github.com/steffenskov/StrongTypedId/blob/main/CHANGELOG.md)

# Cryptography.Wrappers

# Installation

I recommend using the NuGet package: [Cryptography.Wrappers](https://www.nuget.org/packages/Cryptography.Wrappers) however feel free to
clone the source instead if that suits your needs better.

## Examples:

*Encrypt a file with AES:*

    var aes = new Ckode.Encryption.AES();
    var key = aes.GenerateKey(); // Make sure to store the key somewhere for decryption later on
    
    var rawBytes = File.ReadAllBytes(filePath);
    var encrypted = aes.Encrypt(rawBytes, key);
    File.WriteAllBytes(encryptedFilePath, encrypted);

*Encrypt a string with AES, using a password as key:*

    var aes = new Ckode.Encryption.AESWithPassword();
    var key = "My secret";
    
    var rawString = "Something nobody but me should read";
    var encryptedString = aes.Encrypt(rawString, Encoding.UTF8, key);
    
    // To decrypt:
    var decryptedString = aes.Decrypt(encryptedString, Encoding.UTF8, key);

*Encrypt a file with RSA:*

    var rsa = new Ckode.Encryption.RSA();
    var keyPair = rsa.GenerateKeyPair(); // Make sure to store the key pair, and keep the private key private.
    
    var rawBytes = File.ReadAllBytes(filePath);
    var encrypted = rsa.Encrypt(rawBytes, keyPair);
    File.WriteAllBytes(encryptedFilePath, encrypted);
    
    // To decrypt
    rsa.Decrypt(encrypted, keyPair);
    // or
    rsa.Decrypt(encrypted, keyPair.PrivateKey);
