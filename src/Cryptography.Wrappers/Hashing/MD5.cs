namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains MD5 functions.
/// </summary>
public class MD5 : BaseHashAlgorithm<System.Security.Cryptography.MD5>
{
	public MD5() : base(System.Security.Cryptography.MD5.Create)
	{
	}
}