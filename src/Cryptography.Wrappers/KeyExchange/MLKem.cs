using Cryptography.Wrappers.Encryption.Asymmetric;

namespace Cryptography.Wrappers.KeyExchange;

internal class MLKem : IKeyExchange
{
	private readonly MLKemAlgorithm _algorithm;

	public MLKem(MLKemAlgorithm algorithm)
	{
		if (!System.Security.Cryptography.MLKem.IsSupported)
		{
			throw new PlatformNotSupportedException("ML-KEM is not available on your system.");
		}

		_algorithm = algorithm;
	}

	public AsymmetricKeyPair GenerateKeyPair()
	{
		using var receiver = System.Security.Cryptography.MLKem.GenerateKey(_algorithm);
		var encapsulationKey = receiver.ExportEncapsulationKey(); // public, share it
		var decapsulationKey = receiver.ExportDecapsulationKey(); // private, keep secret

		return new AsymmetricKeyPair(encapsulationKey, decapsulationKey);
	}
}