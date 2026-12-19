using System.Security.Cryptography;
using Cryptography.Wrappers.UnitTests.LegacyAlgorithms;
using RSA = Cryptography.Wrappers.Encryption.Asymmetric.RSA;

namespace Cryptography.Wrappers.UnitTests.Encryption.Asymmetric;

public class RSATests
{
	[Fact]
	public void GenerateKeyPair_InvokedTwice_ReturnsDistinctPairs()
	{
		// Arrange
		var rsa = new RSA();

		// Act
		var pair1 = rsa.GenerateKeyPair();
		var pair2 = rsa.GenerateKeyPair();

		// Assert
		Assert.NotEqual(pair1.PublicKey, pair2.PublicKey);
		Assert.NotEqual(pair1.PrivateKey, pair2.PrivateKey);
	}

	[Fact]
	public void GenerateKeyPair_InvokedOnce_PrivateAndPublicKeyAreDifferent()
	{
		// Arrange
		var rsa = new RSA();

		// Act
		var pair = rsa.GenerateKeyPair();

		// Assert
		Assert.NotEqual(pair.PublicKey, pair.PrivateKey);
	}

	[Fact]
	public void RSA_EncryptStringIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt(null!, Encoding.UTF8, keyPair));
	}

	[Fact]
	public void RSA_DecryptStringIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(null!, Encoding.UTF8, keyPair));
	}

	[Fact]
	public void RSA_EncryptStringKeyIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt("Hello world", Encoding.UTF8, publicKey: null!));
	}

	[Fact]
	public void RSA_DecryptStringKeyIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, Encoding.UTF8, privateKey: null!));
	}

	[Fact]
	public void RSA_EncryptStringKeyPairIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt("Hello world", Encoding.UTF8, keyPair: null!));
	}

	[Fact]
	public void RSA_DecryptStringKeyPairIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, Encoding.UTF8, keyPair: null!));
	}

	[Fact]
	public void RSA_EncryptStringWithKeyPairEncodingIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt("Hello world", null!, keyPair));
	}

	[Fact]
	public void RSA_EncryptStringWithPublicKeyEncodingIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt("Hello world", null!, keyPair.PublicKey));
	}

	[Fact]
	public void RSA_DecryptStringWithKeyPairEncodingIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, null!, keyPair));
	}

	[Fact]
	public void RSA_DecryptStringWithPrivateKeyEncodingIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, null!, keyPair.PrivateKey));
	}

	[Fact]
	public void RSA_EncryptString_CanDecryptUsingPrivateKey()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);
		var decrypted = rsa.Decrypt(encrypted, Encoding.UTF8, keyPair);

		// Assert
		Assert.Equal("Hello world", decrypted);
	}

	[Fact]
	public void RSA_EncryptString_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var wrongKey = rsa.GenerateKeyPair();
		var encrypted = rsa.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.ThrowsAny<CryptographicException>(() => rsa.Decrypt(encrypted, Encoding.UTF8, wrongKey));
	}

	[Fact]
	public void RSA_EncryptBytesIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var keyPair = rsa.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt(null!, keyPair));
	}

	[Fact]
	public void RSA_EncryptBytesKeyIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt(bytes, publicKey: null!));
	}

	[Fact]
	public void RSA_DecryptBytesKeyIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt(bytes, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, privateKey: null!));
	}

	[Fact]
	public void RSA_EncryptBytesKeyPairIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Encrypt(bytes, keyPair: null!));
	}

	[Fact]
	public void RSA_DecryptBytesKeyPairIsNull_Throws()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt(bytes, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => rsa.Decrypt(encrypted, keyPair: null!));
	}

	[Fact]
	public void RSA_EncryptBytes_CanDecryptUsingSameKey()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var encrypted = rsa.Encrypt(bytes, keyPair);
		var decrypted = rsa.Decrypt(encrypted, keyPair);

		// Assert
		Assert.Equal(bytes, decrypted);
	}

	[Fact]
	public void RSA_EncryptBytes_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var rsa = new RSA();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = rsa.GenerateKeyPair();

		// Act
		var wrongKey = rsa.GenerateKeyPair();
		var encrypted = rsa.Encrypt(bytes, keyPair);

		// Assert
		Assert.ThrowsAny<CryptographicException>(() => rsa.Decrypt(encrypted, wrongKey));
	}

	[Fact]
	public void DecryptBytes_WasEncryptedWithOldVersion_StillDecrypts()
	{
		// Arrange
#pragma warning disable CS0612 // Type or member is obsolete
		var legacy = new RSA_Legacy();
#pragma warning restore CS0612 // Type or member is obsolete
		var rsa = new RSA();
		var bytes = "Hello world"u8.ToArray();
		using var cipher = new RSACryptoServiceProvider();
		cipher.PersistKeyInCsp = false;

		var encryptedValue = legacy.Encrypt(bytes, cipher.ToXmlString(false));

		// Act
		var decryptedValue = rsa.Decrypt(encryptedValue, cipher.ExportPkcs8PrivateKey());

		// Assert
		Assert.Equal(bytes, decryptedValue);
	}

	[Fact]
	public void DecryptBytes_WasEncryptedWithAnyPadding_StillDecrypts()
	{
		// Arrange
		foreach (var padding in Enum.GetValues<RsaPaddingMode>())
		{
			var rsa = new RSA(padding);
			var bytes = "Hello world"u8.ToArray();
			var keyPair = rsa.GenerateKeyPair();

			var encryptedValue = rsa.Encrypt(bytes, keyPair.PublicKey);

			// Act
			var decryptedValue = new RSA().Decrypt(encryptedValue, keyPair.PrivateKey);

			// Assert
			Assert.Equal(bytes, decryptedValue);
		}
	}

	[Fact]
	public void DecryptBytes_WasEncryptedWithXmlKey_StillDecrypts()
	{
		// Arrange
		var value = "Hello world"u8.ToArray();
		using var cipher = new RSACryptoServiceProvider();
		cipher.PersistKeyInCsp = false;
		var publicKey = Encoding.UTF8.GetBytes(cipher.ToXmlString(false));
		var privateKey = cipher.ExportPkcs8PrivateKey();

		var rsa = new RSA();
		var encryptedValue = rsa.Encrypt(value, publicKey);

		// Act
		var decrypted = rsa.Decrypt(encryptedValue, privateKey);

		// Assert
		Assert.Equal(value, decrypted);
	}

	[Fact]
	public void DecryptBytes_WithXmlKey_StillDecrypts()
	{
		// Arrange
		var value = "Hello world"u8.ToArray();
		using var cipher = new RSACryptoServiceProvider();
		cipher.PersistKeyInCsp = false;
		var publicKey = cipher.ExportSubjectPublicKeyInfo();
		var privateKey = Encoding.UTF8.GetBytes(cipher.ToXmlString(true));

		var rsa = new RSA();
		var encryptedValue = rsa.Encrypt(value, publicKey);

		// Act
		var decrypted = rsa.Decrypt(encryptedValue, privateKey);

		// Assert
		Assert.Equal(value, decrypted);
	}
}