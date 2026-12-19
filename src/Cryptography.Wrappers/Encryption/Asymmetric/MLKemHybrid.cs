using Cryptography.Wrappers.Encryption.Asymmetric.Helpers;
using Cryptography.Wrappers.Encryption.Symmetric;
using Cryptography.Wrappers.KeyExchange;
using HKDF = Cryptography.Wrappers.Derivation.HKDF;
using MLKem = System.Security.Cryptography.MLKem;

namespace Cryptography.Wrappers.Encryption.Asymmetric;

/// <summary>
///     Wrapper around the MLKEM / Kyber algorithm for generating a shared secret. Then using that secret as key for AES
///     encryption (The Hybrid aspect)
/// </summary>
public class MLKemHybrid : IAsymmetricEncryption
{
	private readonly MLKemAlgorithm _algorithm;

	/// <summary>
	///     Initializes a new instance of the <see cref="MLKemHybrid" /> class.
	/// </summary>
	/// <param name="algorithm">ML-KEM algorithm to use, defaults to MLKem768</param>
	/// <exception cref="PlatformNotSupportedException">
	///     Throws PlatformNotSupportedException if ML-KEM is not supported on
	///     your system.
	/// </exception>
	public MLKemHybrid(MLKemAlgorithm? algorithm = null)
	{
		if (!MLKem.IsSupported)
		{
			throw new PlatformNotSupportedException("ML-KEM is not available on your system.");
		}

		_algorithm = algorithm ?? MLKemAlgorithm.MLKem768;
	}

	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair()
	{
		var mlKemKeyPair = new KeyExchange.MLKem(_algorithm).GenerateKeyPair();
		var x25519KeyPair = new X25519().GenerateKeyPair();

		var compositePublicKey = MLKemX25519KeyComposer.Compose(mlKemKeyPair.PublicKey, x25519KeyPair.PublicKey);
		var compositePrivateKey = MLKemX25519KeyComposer.Compose(mlKemKeyPair.PrivateKey, x25519KeyPair.PrivateKey);

		return new AsymmetricKeyPair(compositePublicKey, compositePrivateKey);
	}

	#region Encrypt

	/// <summary>
	///     Encrypt the specified text using the given encoding to get the bytes, and using the given
	///     key pair.
	/// </summary>
	/// <param name="text">Text to encrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="keyPair">Key pair to use for the encryption.</param>
	public byte[] Encrypt(string text, Encoding encoding, AsymmetricKeyPair keyPair)
	{
		ArgumentNullException.ThrowIfNull(text);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(keyPair);
		return Encrypt(text, encoding, keyPair.PublicKey);
	}

	/// <summary>
	///     Encrypt the specified text using the given encoding to get the bytes, and using the given
	///     public key.
	/// </summary>
	/// <param name="text">Text to encrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="publicKey">Public key to use for the encryption.</param>
	public byte[] Encrypt(string text, Encoding encoding, byte[] publicKey)
	{
		ArgumentNullException.ThrowIfNull(text);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(publicKey);
		return Encrypt(encoding.GetBytes(text), publicKey);
	}

	/// <summary>
	///     Encrypt the specified bytes using the given key pair.
	/// </summary>
	/// <param name="bytes">Bytes to encrypt.</param>
	/// <param name="keyPair">Key pair to use for the encryption.</param>
	public byte[] Encrypt(byte[] bytes, AsymmetricKeyPair keyPair)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(keyPair);
		return Encrypt(bytes, keyPair.PublicKey);
	}

	/// <summary>
	///     Encrypt the specified bytes using the given encryption key.
	/// </summary>
	/// <param name="bytes">Bytes to encrypt.</param>
	/// <param name="publicKey">Encryption key to use for the encryption.</param>
	public byte[] Encrypt(byte[] bytes, byte[] publicKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(publicKey);
		var x25519 = new X25519();
		var hkdf = new HKDF(HashAlgorithmName.SHA512);
		var aes = new AES();

		var (mlKemKey, x25519Key) = MLKemX25519KeyComposer.Decompose(publicKey);

		using var sender = MLKem.ImportEncapsulationKey(_algorithm, mlKemKey);
		sender.Encapsulate(out var cipherText, out var mlKemSharedSecret);

		var ephemeralKeys = x25519.GenerateKeyPair();
		var x25519SharedSecret = x25519.DeriveSecret(ephemeralKeys.PrivateKey, x25519Key);
		var outputLength = (byte)(aes.GetKeySize() / 8); // key size is in bits

		var finalKey = hkdf.DeriveHybridKey(mlKemSharedSecret, x25519SharedSecret, outputLength);

		var encryptedBytes = aes.Encrypt(bytes, finalKey);
		var cipherLength = BitConverter.GetBytes(cipherText.Length);

		return [.. cipherLength, .. cipherText, .. ephemeralKeys.PublicKey, outputLength, .. encryptedBytes];
	}

	#endregion

	#region Decrypt

	/// <summary>
	///     Decrypt the specified bytes using the key pair into a string, encoded using the
	///     given encoding.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="keyPair">Key pair to use for the decryption.</param>
	public string Decrypt(byte[] bytes, Encoding encoding, AsymmetricKeyPair keyPair)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(keyPair);
		return Decrypt(bytes, encoding, keyPair.PrivateKey);
	}

	/// <summary>
	///     Decrypt the specified bytes using the decryption key into a string, encoded using the
	///     given encoding.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="privateKey">Decryption key to use for the decryption.</param>
	public string Decrypt(byte[] bytes, Encoding encoding, byte[] privateKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(privateKey);
		return encoding.GetString(Decrypt(bytes, privateKey));
	}

	/// <summary>
	///     Decrypt the specified bytes using the given key pair.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="keyPair">Key pair to use for the decryption.</param>
	public byte[] Decrypt(byte[] bytes, AsymmetricKeyPair keyPair)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(keyPair);
		return Decrypt(bytes, keyPair.PrivateKey);
	}

	/// <summary>
	///     Decrypt the specified bytes using the given private key.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="privateKey">Private key to use for the decryption.</param>
	public byte[] Decrypt(byte[] bytes, byte[] privateKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(privateKey);

		var x25519 = new X25519();
		var hkdf = new HKDF(HashAlgorithmName.SHA512);
		var aes = new AES();

		var (mlKemKey, x25519Key) = MLKemX25519KeyComposer.Decompose(privateKey);
		var byteSpan = bytes.AsSpan();
		var cipherLength = BitConverter.ToInt32(byteSpan[..4]);

		var cipherText = byteSpan[4..(cipherLength + 4)];
		var x25519PublicKey = byteSpan[(cipherLength + 4)..(32 + cipherLength + 4)].ToArray();
		var outputLength = byteSpan[cipherLength + 32 + 4];
		var encryptedBytes = byteSpan[(cipherLength + 4 + 32 + 1)..];

		using var receiver = MLKem.ImportDecapsulationKey(_algorithm, mlKemKey);
		var mlKemSharedSecret = receiver.Decapsulate([.. cipherText]);
		var x25519SharedSecret = x25519.DeriveSecret(x25519Key, x25519PublicKey);
		var finalKey = hkdf.DeriveHybridKey(mlKemSharedSecret, x25519SharedSecret, outputLength);

		return aes.Decrypt([.. encryptedBytes], finalKey);
	}

	#endregion
}