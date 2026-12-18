namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA1 functions
/// </summary>
public class SHA1 : BaseHashAlgorithm<System.Security.Cryptography.SHA1>
{
	public SHA1() : base(System.Security.Cryptography.SHA1.Create)
	{
	}
}