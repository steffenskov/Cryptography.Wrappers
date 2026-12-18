namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA3-256 functions.
/// </summary>
public class SHA3_256 : BaseHashAlgorithm<System.Security.Cryptography.SHA3_256>
{
	public SHA3_256() : base(System.Security.Cryptography.SHA3_256.Create)
	{
	}
}