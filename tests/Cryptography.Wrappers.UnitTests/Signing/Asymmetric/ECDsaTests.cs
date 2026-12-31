using Cryptography.Wrappers.Signing.Asymmetric;

namespace Cryptography.Wrappers.UnitTests.Signing.Asymmetric;

public class ECDsaTests
{
	[Fact]
	public void GenerateKey_CalledMultipleTimes_ReturnsUniqueValues()
	{
		// Arrange
		var ecdsa = new ECDsa();

		// Act
		var keys = Enumerable.Range(0, 100)
			.AsParallel()
			.Select(_ => Convert.ToBase64String(BundleKeyPair(ecdsa.GenerateKeyPair(ECCurves.NistP256))))
			.ToList();

		// Assert
		Assert.Distinct(keys, StringComparer.Ordinal);
	}

	private static byte[] BundleKeyPair(AsymmetricKeyPair keyPair)
	{
		return [.. keyPair.PrivateKey, .. keyPair.PublicKey];
	}

	[Fact]
	public void Sign_ByteData_CanVerify()
	{
		// Arrange
		var ecdsa = new ECDsa();
		var data = "Hello world"u8.ToArray();
		var keys = ecdsa.GenerateKeyPair(ECCurves.BrainpoolP160r1);

		// Act
		var signed = ecdsa.Sign(data, keys.PrivateKey);

		// Assert
		var (retrievedData, isValid) = ecdsa.Verify(signed, keys.PublicKey);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Sign_StringData_CanVerify()
	{
		// Arrange
		var ecdsa = new ECDsa();
		var data = "Hello world";
		var keys = ecdsa.GenerateKeyPair(ECCurves.NistP256);

		// Act
		var signed = ecdsa.Sign(data, Encoding.UTF8, keys.PrivateKey);

		// Assert
		var (retrievedData, isValid) = ecdsa.Verify(signed, Encoding.UTF8, keys.PublicKey);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedEncoding_SignatureValidButDataScrambled()
	{
		// Arrange
		var ecdsa = new ECDsa();
		var data = "Hello world";
		var keys = ecdsa.GenerateKeyPair(ECCurves.NistP256);
		var signed = ecdsa.Sign(data, Encoding.UTF8, keys.PrivateKey);

		// Act
		var (retrievedData, isValid) = ecdsa.Verify(signed, Encoding.UTF32, keys.PublicKey);

		// Assert
		Assert.True(isValid);
		Assert.NotEqual(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedAlgorithm_Throws()
	{
		// Arrange
		var ecdsa = new ECDsa();
		var data = "Hello world";
		var signingKeys = ecdsa.GenerateKeyPair(ECCurves.NistP256);
		var verificationKeys = ecdsa.GenerateKeyPair(ECCurves.NistP384);
		var signed = ecdsa.Sign(data, Encoding.UTF8, signingKeys.PrivateKey);

		// Act && Assert
		var ex = Assert.Throws<ArgumentException>(() => ecdsa.Verify(signed, Encoding.UTF32, verificationKeys.PublicKey));

		Assert.Equal($"The combined data used a different curve ({ECCurves.NistP256}) than the public key supplied ({ECCurves.NistP384}) (Parameter 'publicKey')", ex.Message);
	}
}