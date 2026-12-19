using Cryptography.Wrappers.Encryption.Asymmetric;

namespace Cryptography.Wrappers.KeyExchange;

internal class X25519 : IKeyExchange
{
	public X25519()
	{
		if (!X25519DiffieHellman.IsSupported)
		{
			throw new PlatformNotSupportedException("X25519DiffieHellman is not available on your system.");
		}
	}

	public AsymmetricKeyPair GenerateKeyPair()
	{
		using var key = X25519DiffieHellman.GenerateKey();

		return new AsymmetricKeyPair(key.ExportPublicKey(), key.ExportPrivateKey());
	}

	public byte[] DeriveSecret(byte[] privateKey, byte[] publicKey)
	{
		using var key = X25519DiffieHellman.ImportPrivateKey(privateKey);

		return key.DeriveRawSecretAgreement(publicKey);
	}
}