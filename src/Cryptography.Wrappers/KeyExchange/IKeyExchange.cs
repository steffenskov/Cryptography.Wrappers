using Cryptography.Wrappers.Encryption.Asymmetric;

namespace Cryptography.Wrappers.KeyExchange;

internal interface IKeyExchange
{
	AsymmetricKeyPair GenerateKeyPair();
}