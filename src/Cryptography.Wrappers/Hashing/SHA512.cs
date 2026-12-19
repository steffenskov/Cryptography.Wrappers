namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA512 functions
/// </summary>
public class SHA512 : BaseHashAlgorithm<System.Security.Cryptography.SHA512>
{
	public SHA512() : base(System.Security.Cryptography.SHA512.Create)
	{
	}
}