namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA3-384 functions.
/// </summary>
public class SHA3_384 : BaseHashAlgorithm<System.Security.Cryptography.SHA3_384>
{
	public SHA3_384() : base(System.Security.Cryptography.SHA3_384.Create)
	{
	}
}