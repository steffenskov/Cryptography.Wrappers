using Cryptography.Wrappers.Signing.Asymmetric;
using Cryptography.Wrappers.Signing.Asymmetric.Helpers;

namespace Cryptography.Wrappers.UnitTests.Signing.Asymmetric.Helpers;

public class MLDsaECDsaKeyComposerTests
{
	[Fact]
	public void Decompose_FromComposed_ReturnsEqualValues()
	{
		// Arrange
		var mldsa = new MLDsa();
		var ecdsa = new ECDsa();

		var mldsaKeys = mldsa.GenerateKeyPair(MLDsaAlgorithms.MLDsa44);
		var ecdsaKeys = ecdsa.GenerateKeyPair(ECCurves.NistP256);

		var composedPublicKeys = MLDsaECDsaKeyComposer.Compose(mldsaKeys.PublicKey, ecdsaKeys.PublicKey);
		var composedPrivateKeys = MLDsaECDsaKeyComposer.Compose(mldsaKeys.PrivateKey, ecdsaKeys.PrivateKey);

		// Act
		var decomposedPublicKeys = MLDsaECDsaKeyComposer.Decompose(composedPublicKeys);
		var decomposedPrivateKeys = MLDsaECDsaKeyComposer.Decompose(composedPrivateKeys);

		// Assert
		Assert.Equal(mldsaKeys.PublicKey, decomposedPublicKeys.MLDsaKey);
		Assert.Equal(ecdsaKeys.PublicKey, decomposedPublicKeys.ECDsaKey);

		Assert.Equal(mldsaKeys.PrivateKey, decomposedPrivateKeys.MLDsaKey);
		Assert.Equal(ecdsaKeys.PrivateKey, decomposedPrivateKeys.ECDsaKey);
	}
}