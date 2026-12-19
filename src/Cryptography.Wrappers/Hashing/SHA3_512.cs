namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA3-512 functions.
/// </summary>
public class SHA3_512 : BaseHashAlgorithm<System.Security.Cryptography.SHA3_512>
{
	public SHA3_512() : base(System.Security.Cryptography.SHA3_512.Create)
	{
	}
}