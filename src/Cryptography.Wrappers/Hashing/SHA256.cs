namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA256 functions.
/// </summary>
public class SHA256 : BaseHashAlgorithm<System.Security.Cryptography.SHA256>
{
	public SHA256() : base(System.Security.Cryptography.SHA256.Create)
	{
	}
}