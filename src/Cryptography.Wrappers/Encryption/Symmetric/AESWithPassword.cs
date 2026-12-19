using Cryptography.Wrappers.Encryption.Helpers;
using Cryptography.Wrappers.Hashing;

namespace Cryptography.Wrappers.Encryption.Symmetric;

/// <summary>
///     Wrapper around the symmetrical AES encryption. Offers encryption/decryption using a string
///     password. The password will automatically be strongly hashed using PBKDF2-SHA512.
/// </summary>
public class AESWithPassword
{
	private readonly PBKDF2 _pbkdf2;

	/// <summary>
	///     Initializes a new instance of the <see cref="AESWithPassword" /> class,
	///     setting how many iterations the used passwords should be hashed with.
	/// </summary>
	/// <param name="iterations">Number of iterations to use for hashing the passwords, defaults to 2^15.</param>
	public AESWithPassword(int iterations) : this()
	{
		_pbkdf2.Configuration.Iterations = iterations;
	}

	/// <summary>
	///     Initializes a new instance of the <see cref="AESWithPassword" /> class with a default PBKDF2 configuration.
	/// </summary>
	public AESWithPassword() : this(new PBKDF2
	{
		Configuration =
		{
			HashAlgorithmName = HashAlgorithmName.SHA512
		}
	})
	{
	}

	/// <summary>
	///     Initializes a new instance of the <see cref="AESWithPassword" /> class with a specific PBKDF2 instance for hashing.
	/// </summary>
	public AESWithPassword(PBKDF2 pbkdf2)
	{
		_pbkdf2 = pbkdf2;
	}

	private static byte[] Transform(byte[] bytes, Func<ICryptoTransform> selectCryptoTransform)
	{
		using var transform = selectCryptoTransform();
		using var memoryStream = new MemoryStream();
		using (var cryptoStream = new CryptoStream(memoryStream, transform, CryptoStreamMode.Write))
		{
			cryptoStream.Write(bytes, 0, bytes.Length);
		}

		return memoryStream.ToArray();
	}

	#region ICipher methods

	#region Encryption

	/// <summary>
	///     Encrypt the specified text using the given encoding to get the bytes, and the password as
	///     encryption key.
	/// </summary>
	/// <param name="text">Text to encrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="password">Password to use as encryption key.</param>
	public byte[] Encrypt(string text, Encoding encoding, string password)
	{
		return Encrypt(encoding.GetBytes(text), password);
	}

	/// <summary>
	///     Encrypt the specified bytes using the password as encryption key.
	/// </summary>
	/// <param name="bytes">Bytes to encrypt.</param>
	/// <param name="password">Password to use as encryption key.</param>
	public byte[] Encrypt(byte[] bytes, string password)
	{
		using var aes = Aes.Create();
		aes.KeySize = aes.LegalKeySizes.Max(keySize => keySize.MaxSize);
		var saltLength = aes.KeySize / 8;
		var cryptoKey = CreateSaltAndKey(password, saltLength);

		aes.GenerateIV();
		aes.Key = cryptoKey.Key;

		var cipher = Transform(bytes, aes.CreateEncryptor);

		return new EncryptedCipherWithSalt { KeySize = aes.KeySize, Cipher = cipher, CryptoSalt = cryptoKey.Salt, IV = aes.IV }.ToBytes();
	}

	#endregion Encryption

	#region Decryption

	/// <summary>
	///     Decrypt the specified bytes using the password.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="password">Password the cipher was encrypted with.</param>
	public byte[] Decrypt(byte[] bytes, string password)
	{
		var encryptedCipher = new EncryptedCipherWithSalt(bytes);

		using var aes = Aes.Create();
		aes.KeySize = encryptedCipher.KeySize;
		aes.IV = encryptedCipher.IV;
		aes.Key = CreateKey(password, encryptedCipher.CryptoSalt);

		return Transform(encryptedCipher.Cipher, aes.CreateDecryptor);
	}

	/// <summary>
	///     Decrypt the specified bytes using the password into a string, encoded using the given encoding.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="password">Password the cipher was encrypted with.</param>
	public string Decrypt(byte[] bytes, Encoding encoding, string password)
	{
		return encoding.GetString(Decrypt(bytes, password));
	}

	#endregion Decryption

	#endregion ICipher methods

	#region Key creation

	private byte[] CreateKey(string password, byte[] salt)
	{
		return _pbkdf2.PerformHashing(password, salt, _pbkdf2.Configuration.Iterations, salt.Length);
	}

	private SaltAndKey CreateSaltAndKey(string password, int saltLength)
	{
		var salt = RandomNumberGenerator.GetBytes(saltLength);
		return new SaltAndKey { Salt = salt, Key = _pbkdf2.PerformHashing(password, salt, _pbkdf2.Configuration.Iterations, saltLength) };
	}

	private class SaltAndKey
	{
		public required byte[] Key { get; init; }
		public required byte[] Salt { get; init; }
	}

	#endregion Key creation
}