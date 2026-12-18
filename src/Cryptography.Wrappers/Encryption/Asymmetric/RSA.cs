namespace Cryptography.Wrappers.Encryption.Asymmetric;

public enum RsaPaddingMode : byte
{
	Pkcs1 = 0,
	OaepSHA1 = 1
}

/// <summary>
///     Wrapper around the asymmetrical RSA encryption. Offers encryption/decryption using a pair of
///     keys (public / private).
/// </summary>
public class RSA : IAsymmetricEncryption
{
	private static readonly byte[] _header = [.. "CRYP"u8];
	private readonly RsaPaddingMode _paddingMode;

	/// <summary>
	///     Initializes a new instance of the <see cref="RSA" /> class.
	/// </summary>
	/// <param name="paddingMode">Which padding mode to use, defaults to the more modern OaepSHA1</param>
	public RSA(RsaPaddingMode paddingMode = RsaPaddingMode.OaepSHA1)
	{
		_paddingMode = paddingMode;
	}

	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair()
	{
		using var cipher = new RSACryptoServiceProvider();
		cipher.PersistKeyInCsp = false;
		return new AsymmetricKeyPair(cipher.ExportSubjectPublicKeyInfo(), cipher.ExportPkcs8PrivateKey());
	}

	private static RSAEncryptionPadding GetEncryptionPadding(RsaPaddingMode paddingMode)
	{
		return paddingMode switch
		{
			RsaPaddingMode.Pkcs1 => RSAEncryptionPadding.Pkcs1,
			RsaPaddingMode.OaepSHA1 => RSAEncryptionPadding.OaepSHA1,
			_ => throw new NotSupportedException($"RsaPaddingMode value {paddingMode} is not supported")
		};
	}

	#region Encryption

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
		using var cipher = CreateCipherForEncryption(publicKey);
		var encryptedValue = cipher.Encrypt(bytes, GetEncryptionPadding(_paddingMode));
		return [.. _header, (byte)_paddingMode, .. encryptedValue];
	}

	#endregion Encryption

	#region Decryption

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

		using var cipher = CreateCipherForDecryption(privateKey);

		var bytesAsSpan = bytes.AsSpan();

		var hasHeader = bytesAsSpan.Length > 4 && bytesAsSpan[..4].SequenceEqual(_header);

		if (!hasHeader)
		{
			return cipher.Decrypt(bytes, RSAEncryptionPadding.Pkcs1);
		}

		var paddingMode = (RsaPaddingMode)bytesAsSpan[4];
		var encryptedBytes = bytesAsSpan[5..];
		var padding = GetEncryptionPadding(paddingMode);
		return cipher.Decrypt(encryptedBytes, padding);
	}

	#endregion Decryption

	#region Cipher creation

	private static RSACryptoServiceProvider CreateCipherForDecryption(byte[] privateKey)
	{
		ArgumentNullException.ThrowIfNull(privateKey);

		var cipher = new RSACryptoServiceProvider { PersistKeyInCsp = false };
		if (privateKey[0] == '<')
		{
			cipher.FromXmlString(Encoding.UTF8.GetString(privateKey));
		}
		else
		{
			cipher.ImportPkcs8PrivateKey(privateKey, out _);
		}

		return cipher;
	}

	static internal RSACryptoServiceProvider CreateCipherForEncryption(byte[] publicKey)
	{
		ArgumentNullException.ThrowIfNull(publicKey);

		var cipher = new RSACryptoServiceProvider { PersistKeyInCsp = false };
		if (publicKey[0] == '<')
		{
			cipher.FromXmlString(Encoding.UTF8.GetString(publicKey));
		}
		else
		{
			cipher.ImportSubjectPublicKeyInfo(publicKey, out _);
		}

		return cipher;
	}

	#endregion Cipher creation
}