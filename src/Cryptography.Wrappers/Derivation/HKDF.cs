namespace Cryptography.Wrappers.Derivation;

internal class HKDF
{
	private readonly HashAlgorithmName _hashAlgorithmName;

	public HKDF(HashAlgorithmName hashAlgorithmName)
	{
		_hashAlgorithmName = hashAlgorithmName;
	}

	public byte[] DeriveHybridKey(byte[] mlKemSecret, byte[] x25519Secret, int outputLength)
	{
		// 1. Concatenate the secrets. 
		// The order doesn't strictly matter as long as it's consistent, 
		// but concatenating them is the standard way to feed HKDF.
		byte[] combinedSecrets = [.. mlKemSecret, .. x25519Secret];

		// 2. Use HKDF to derive the final key.
		// salt: null is acceptable here as the two secrets already provide high entropy.
		// info: This is a 'context' string. It ensures that if you use the same 
		// secrets in a different context (e.g., a different protocol), you get a different key.
		var info = "Hybrid-X25519-MLKEM-AES512"u8.ToArray();

		// outputLength: 64 bytes = 512 bits. 
		// (Note: Standard AES is 128/256 bits, but I'm using 64 to match your AES-512 requirement)
		return System.Security.Cryptography.HKDF.DeriveKey(
			HashAlgorithmName.SHA512,
			combinedSecrets,
			outputLength,
			null, // null for salt, as the two secrets already have high entropy
			info
		);
	}
}