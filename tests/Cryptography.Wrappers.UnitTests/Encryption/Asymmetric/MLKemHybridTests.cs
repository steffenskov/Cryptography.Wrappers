using System.Security.Cryptography;

namespace Cryptography.Wrappers.UnitTests.Encryption.Asymmetric;

public class MLKemHybridTests
{
	[Fact]
	public void GenerateKeyPair_InvokedTwice_ReturnsDistinctPairs()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();

		// Act
		var pair1 = mlKemHybrid.GenerateKeyPair();
		var pair2 = mlKemHybrid.GenerateKeyPair();

		// Assert
		Assert.NotEqual(pair1.PublicKey, pair2.PublicKey);
		Assert.NotEqual(pair1.PrivateKey, pair2.PrivateKey);
	}

	[Fact]
	public void GenerateKeyPair_InvokedOnce_PrivateAndPublicKeyAreDifferent()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();

		// Act
		var pair = mlKemHybrid.GenerateKeyPair();

		// Assert
		Assert.NotEqual(pair.PublicKey, pair.PrivateKey);
	}

	[Fact]
	public void MLKemHybrid_EncryptStringIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt(null!, Encoding.UTF8, keyPair));
	}

	[Fact]
	public void MLKemHybrid_DecryptStringIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(null!, Encoding.UTF8, keyPair));
	}

	[Fact]
	public void MLKemHybrid_EncryptStringKeyIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, publicKey: null!));
	}

	[Fact]
	public void MLKemHybrid_DecryptStringKeyIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, Encoding.UTF8, privateKey: null!));
	}

	[Fact]
	public void MLKemHybrid_EncryptStringKeyPairIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair: null!));
	}

	[Fact]
	public void MLKemHybrid_DecryptStringKeyPairIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, Encoding.UTF8, keyPair: null!));
	}

	[Fact]
	public void MLKemHybrid_EncryptStringWithKeyPairEncodingIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt("Hello world", null!, keyPair));
	}

	[Fact]
	public void MLKemHybrid_EncryptStringWithPublicKeyEncodingIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt("Hello world", null!, keyPair.PublicKey));
	}

	[Fact]
	public void MLKemHybrid_DecryptStringWithKeyPairEncodingIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, null!, keyPair));
	}

	[Fact]
	public void MLKemHybrid_DecryptStringWithPrivateKeyEncodingIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, null!, keyPair.PrivateKey));
	}

	[Fact]
	public void MLKemHybrid_EncryptString_CanDecryptUsingPrivateKey()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);
		var decrypted = mlKemHybrid.Decrypt(encrypted, Encoding.UTF8, keyPair);

		// Assert
		Assert.Equal("Hello world", decrypted);
	}

	[Fact]
	public void MLKemHybrid_EncryptString_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var wrongKey = mlKemHybrid.GenerateKeyPair();
		var encrypted = mlKemHybrid.Encrypt("Hello world", Encoding.UTF8, keyPair);

		// Assert
		Assert.ThrowsAny<CryptographicException>(() => mlKemHybrid.Decrypt(encrypted, Encoding.UTF8, wrongKey));
	}

	[Fact]
	public void MLKemHybrid_EncryptBytesIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt(null!, keyPair));
	}

	[Fact]
	public void MLKemHybrid_EncryptBytesKeyIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt(bytes, publicKey: null!));
	}

	[Fact]
	public void MLKemHybrid_DecryptBytesKeyIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt(bytes, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, privateKey: null!));
	}

	[Fact]
	public void MLKemHybrid_EncryptBytesKeyPairIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };

		// Act && Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Encrypt(bytes, keyPair: null!));
	}

	[Fact]
	public void MLKemHybrid_DecryptBytesKeyPairIsNull_Throws()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt(bytes, keyPair);

		// Assert
		Assert.Throws<ArgumentNullException>(() => mlKemHybrid.Decrypt(encrypted, keyPair: null!));
	}

	[Fact]
	public void MLKemHybrid_EncryptBytes_CanDecryptUsingSameKey()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var encrypted = mlKemHybrid.Encrypt(bytes, keyPair);
		var decrypted = mlKemHybrid.Decrypt(encrypted, keyPair);

		// Assert
		Assert.Equal(bytes, decrypted);
	}

	[Fact]
	public void MLKemHybrid_EncryptBytes_CannotDecryptUsingDifferentKey()
	{
		// Arrange
		var mlKemHybrid = new MLKemHybrid();
		var bytes = new byte[] { 1, 2, 3, 4, 5 };
		var keyPair = mlKemHybrid.GenerateKeyPair();

		// Act
		var wrongKey = mlKemHybrid.GenerateKeyPair();
		var encrypted = mlKemHybrid.Encrypt(bytes, keyPair);

		// Assert
		Assert.ThrowsAny<CryptographicException>(() => mlKemHybrid.Decrypt(encrypted, wrongKey));
	}
}