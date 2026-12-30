namespace Cryptography.Wrappers.Signing.Asymmetric;

public enum MLDsaHybridStrengths
{
	/// <summary>
	///     Uses MLDsa44 for ML-DSA and NistP256 for ECDSA
	/// </summary>
	Low,

	/// <summary>
	///     Uses MLDsa65 for ML-DSA and NistP384 for ECDSA
	/// </summary>
	Medium,

	/// <summary>
	///     Uses MLDsa87 for ML-DSA and NistP521 for ECDSA
	/// </summary>
	High
}