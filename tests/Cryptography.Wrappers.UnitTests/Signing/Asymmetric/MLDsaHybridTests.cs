using Cryptography.Wrappers.Signing.Asymmetric;

namespace Cryptography.Wrappers.UnitTests.Signing.Asymmetric;

public class MLDsaHybridTests
{
	[Fact]
	public void GenerateKey_CalledMultipleTimes_ReturnsUniqueValues()
	{
		// Arrange
		var mldsa = new MLDsaHybrid();

		// Act
		var keys = Enumerable.Range(0, 100)
			.AsParallel()
			.Select(_ => Convert.ToBase64String(BundleKeyPair(mldsa.GenerateKeyPair(MLDsaHybridStrengths.Low))))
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
		var mldsa = new MLDsaHybrid();
		var data = "Hello world"u8.ToArray();
		var keys = mldsa.GenerateKeyPair(MLDsaHybridStrengths.Low);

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
		var mldsa = new MLDsaHybrid();
		var data = "Hello world";
		var keys = mldsa.GenerateKeyPair(MLDsaHybridStrengths.Low);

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
		var mldsa = new MLDsaHybrid();
		var data = "Hello world";
		var keys = mldsa.GenerateKeyPair(MLDsaHybridStrengths.Low);
		var signed = mldsa.Sign(data, Encoding.UTF8, keys.PrivateKey);

		// Act
		var (retrievedData, isValid) = mldsa.Verify(signed, Encoding.UTF32, keys.PublicKey);

		// Assert
		Assert.True(isValid);
		Assert.NotEqual(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedMLDsaAlgorithm_Throws()
	{
		// Arrange
		var mldsa = new MLDsaHybrid();
		var data = "Hello world";
		var signingKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44, ECCurves.NistP256);
		var verificationKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa65, ECCurves.NistP256);
		var signed = mldsa.Sign(data, Encoding.UTF8, signingKeys.PrivateKey);

		// Act && Assert
		var ex = Assert.Throws<ArgumentException>(() => mldsa.Verify(signed, Encoding.UTF32, verificationKeys.PublicKey));

		Assert.Equal($"The combined data used a different algorithm ({MLDsaAlgorithms.MLDsa44}) than the public key supplied ({MLDsaAlgorithms.MLDsa65}) (Parameter 'publicKey')",
			ex.Message);
	}

	[Fact]
	public void Verify_MismatchedECDsaCurve_Throws()
	{
		// Arrange
		var mldsa = new MLDsaHybrid();
		var data = "Hello world";
		var signingKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44, ECCurves.NistP256);
		var verificationKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44, ECCurves.NistP384);
		var signed = mldsa.Sign(data, Encoding.UTF8, signingKeys.PrivateKey);

		// Act && Assert
		var ex = Assert.Throws<ArgumentException>(() => mldsa.Verify(signed, Encoding.UTF32, verificationKeys.PublicKey));

		Assert.Equal($"The combined data used a different curve ({ECCurves.NistP256}) than the public key supplied ({ECCurves.NistP384}) (Parameter 'publicKey')",
			ex.Message);
	}
}