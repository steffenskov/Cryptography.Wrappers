using System.Security.Cryptography;

namespace Cryptography.Wrappers.UnitTests.Encryption.Symmetric;

public class AESWithPasswordTests
{
	[Fact]
	[Obsolete("Obsolete")]
	public void TwoWaysToCreateKeys()
	{
		var iterations = 1 << 15;
		using var aes = Aes.Create();
		aes.KeySize = aes.LegalKeySizes.Max(keySize => keySize.MaxSize);
		var saltLength = aes.KeySize / 8;
		using var deriveBytes = new Rfc2898DeriveBytes("Hello world", saltLength, iterations, HashAlgorithmName.SHA512);
		var salt = deriveBytes.Salt;
		var rngSalt = RandomNumberGenerator.GetBytes(saltLength);

		var key = deriveBytes.GetBytes(saltLength);
		var rngKey = RandomNumberGenerator.GetBytes(saltLength);

		Assert.Equal(salt.Length, rngSalt.Length);
		Assert.Equal(key.Length, rngKey.Length);
	}

	[Fact]
	public void AESWithPassword_EncryptString_CanDecryptUsingSameKey()
	{
		// Arrange
		var aes = new AESWithPassword(1 << 15);
		var key = "My secret";

		// Act
		var encrypted = aes.Encrypt("Hello world", Encoding.UTF8, key);
		var decrypted = aes.Decrypt(encrypted, Encoding.UTF8, key);

		// Assert
		Assert.Equal("Hello world", decrypted);
	}

	[Fact]
	public void AESWithPassword_EncryptString_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var aes = new AESWithPassword();
		var key = "My secret";

		// Act
		var wrongKey = "Could this be the secret?";
		var encrypted = aes.Encrypt("Hello world", Encoding.UTF8, key);

		// Assert
		Assert.Throws<CryptographicException>(() => aes.Decrypt(encrypted, Encoding.UTF8, wrongKey));
	}

	[Fact]
	public void AESWithPassword_EncryptBytes_CanDecryptUsingSameKey()
	{
		// Arrange
		var aes = new AESWithPassword();
		byte[] bytes = { 1, 2, 3, 4, 5 };
		var key = "My secret";

		// Act
		var encrypted = aes.Encrypt(bytes, key);
		var decrypted = aes.Decrypt(encrypted, key);

		// Assert
		Assert.Equal(bytes, decrypted);
	}

	[Fact]
	public void AESWithPassword_EncryptBytes_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var aes = new AESWithPassword();
		byte[] bytes = { 1, 2, 3, 4, 5 };
		var key = "My secret";

		// Act
		var wrongKey = "Could this be the secret?";
		var encrypted = aes.Encrypt(bytes, key);

		// Assert
		Assert.Throws<CryptographicException>(() => aes.Decrypt(encrypted, wrongKey));
	}
}