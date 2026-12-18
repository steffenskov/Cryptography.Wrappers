using Cryptography.Wrappers.Encryption.Symmetric;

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
		using var receiver = MLKem.GenerateKey(_algorithm);
		var encapsulationKey = receiver.ExportEncapsulationKey(); // public, share it
		var decapsulationKey = receiver.ExportDecapsulationKey(); // private, keep secret

		return new AsymmetricKeyPair(Convert.ToBase64String(encapsulationKey), Convert.ToBase64String(decapsulationKey));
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
	public byte[] Encrypt(string text, Encoding encoding, string publicKey)
	{
		ArgumentNullException.ThrowIfNull(text);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(publicKey);
		ArgumentException.ThrowIfNullOrWhiteSpace(publicKey);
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
	public byte[] Encrypt(byte[] bytes, string publicKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(publicKey);
		ArgumentException.ThrowIfNullOrWhiteSpace(publicKey);
		var (cipherText, sharedSecret) = Encapsulate(publicKey);

		var aes = new AES();
		var encryptedBytes = aes.Encrypt(bytes, sharedSecret);
		var cipherLength = BitConverter.GetBytes(cipherText.Length);
		return [.. cipherLength, .. cipherText, .. encryptedBytes];
	}

	private (byte[] CipherText, byte[] SharedSecret) Encapsulate(string publicKey)
	{
		using var sender = MLKem.ImportEncapsulationKey(_algorithm, Convert.FromBase64String(publicKey));
		sender.Encapsulate(out var cipherText, out var sharedSecret);

		return (cipherText, sharedSecret);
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
	public string Decrypt(byte[] bytes, Encoding encoding, string privateKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(encoding);
		ArgumentNullException.ThrowIfNull(privateKey);
		ArgumentException.ThrowIfNullOrWhiteSpace(privateKey);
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
	public byte[] Decrypt(byte[] bytes, string privateKey)
	{
		ArgumentNullException.ThrowIfNull(bytes);
		ArgumentNullException.ThrowIfNull(privateKey);
		ArgumentException.ThrowIfNullOrWhiteSpace(privateKey);
		var byteSpan = bytes.AsSpan();
		var cipherLength = BitConverter.ToInt32(byteSpan[..4]);

		var cipherText = byteSpan[4..(cipherLength + 4)];
		var encryptedBytes = byteSpan[(cipherLength + 4)..];

		var sharedSecret = Decapsulate(cipherText, privateKey);

		var aes = new AES();
		return aes.Decrypt([.. encryptedBytes], sharedSecret);
	}

	private byte[] Decapsulate(Span<byte> cipherText, string privateKey)
	{
		using var receiver = MLKem.ImportDecapsulationKey(_algorithm, Convert.FromBase64String(privateKey));
		return receiver.Decapsulate([.. cipherText]);
	}

	#endregion
}