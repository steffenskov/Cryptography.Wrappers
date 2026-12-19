namespace Cryptography.Wrappers.Hashing;

/// <summary>
///     Contains SHA384 functions
/// </summary>
public class SHA384 : BaseHashAlgorithm<System.Security.Cryptography.SHA384>
{
	public SHA384() : base(System.Security.Cryptography.SHA384.Create)
	{
	}
}