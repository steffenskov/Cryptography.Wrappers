using Cryptography.Wrappers.Signing.Asymmetric;

namespace Cryptography.Wrappers.UnitTests.Signing.Asymmetric;

public class MLDsaTests
{
	[Fact]
	public void GenerateKey_CalledMultipleTimes_ReturnsUniqueValues()
	{
		// Arrange
		var mldsa = new MLDsa();

		// Act
		var keys = Enumerable.Range(0, 100)
			.AsParallel()
			.Select(_ => Convert.ToBase64String(BundleKeyPair(mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44))))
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
		var mldsa = new MLDsa();
		var data = "Hello world"u8.ToArray();
		var keys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44);

		// Act
		var signed = mldsa.Sign(data, keys.PrivateKey);

		// Assert
		var (retrievedData, isValid) = mldsa.Verify(signed, keys.PublicKey);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Sign_StringData_CanVerify()
	{
		// Arrange
		var mldsa = new MLDsa();
		var data = "Hello world";
		var keys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44);

		// Act
		var signed = mldsa.Sign(data, Encoding.UTF8, keys.PrivateKey);

		// Assert
		var (retrievedData, isValid) = mldsa.Verify(signed, Encoding.UTF8, keys.PublicKey);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedEncoding_SignatureValidButDataScrambled()
	{
		// Arrange
		var mldsa = new MLDsa();
		var data = "Hello world";
		var keys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44);
		var signed = mldsa.Sign(data, Encoding.UTF8, keys.PrivateKey);

		// Act
		var (retrievedData, isValid) = mldsa.Verify(signed, Encoding.UTF32, keys.PublicKey);

		// Assert
		Assert.True(isValid);
		Assert.NotEqual(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedAlgorithm_Throws()
	{
		// Arrange
		var mldsa = new MLDsa();
		var data = "Hello world";
		var signingKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44);
		var verificationKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa65);
		var signed = mldsa.Sign(data, Encoding.UTF8, signingKeys.PrivateKey);

		// Act && Assert
		var ex = Assert.Throws<ArgumentException>(() => mldsa.Verify(signed, Encoding.UTF32, verificationKeys.PublicKey));

		Assert.Equal($"The combined data used a different algorithm ({MLDsaAlgorithms.MLDsa44}) than the public key supplied ({MLDsaAlgorithms.MLDsa65}) (Parameter 'publicKey')", ex.Message);
	}
}