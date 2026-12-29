namespace Cryptography.Wrappers.Signing.Symmetric;

public delegate KeyedHashAlgorithm KeyedHashAlgorithmFactory(byte[] key);

/// <summary>
///     Wrapper class around HMAC based algorithms. Offer signing and verification of datas using fixed-time
///     comparison for verification.
/// </summary>
public class HMAC : ISigning<byte[]>
{
	private readonly KeyedHashAlgorithmFactory _algorithmFactory;

	/// <summary>
	///     Instantiate a new HMAC using SHA3-512
	/// </summary>
	public HMAC() : this(key => new HMACSHA3_512(key))
	{
	}

	/// <summary>
	///     Instantiate a new HMAC with the algorithm of your choice.
	/// </summary>
	/// <param name="algorithmFactory">Factory method to instantiate the desired algorithm</param>
	public HMAC(KeyedHashAlgorithmFactory algorithmFactory)
	{
		_algorithmFactory = algorithmFactory;
	}

	/// <summary>
	///     Generate a key for the default SHA3-512 algorithm using its default constructor.
	/// </summary>
	/// <returns>Randomly generated key to use for signing</returns>
	public static byte[] GenerateKey()
	{
		return GenerateKey(() => new HMACSHA3_512());
	}

	/// <summary>
	///     Generate a key for the given algorithm using its default constructor.
	/// </summary>
	/// <param name="algorithmFactory">Factory method to instantiate the desired algorithm</param>
	/// <returns>Randomly generated key to use for signing</returns>
	public static byte[] GenerateKey(Func<KeyedHashAlgorithm> algorithmFactory)
	{
		using var hmac = algorithmFactory();
		return hmac.Key;
	}

	#region Sign

	/// <summary>
	///     Signs a data using the supplied encoding and key.
	/// </summary>
	/// <param name="data">data to sign</param>
	/// <param name="encoding">encoding to use for signing</param>
	/// <param name="key">key to use for signing</param>
	/// <returns>HMAC signature and data combined</returns>
	public byte[] Sign(string data, Encoding encoding, byte[] key)
	{
		return Sign(encoding.GetBytes(data), key);
	}

	/// <summary>
	///     Signs a data using the supplied key.
	/// </summary>
	/// <param name="data">data to sign</param>
	/// <param name="key">key to use for signing</param>
	/// <returns>HMAC signature and data combined</returns>
	public byte[] Sign(byte[] data, byte[] key)
	{
		using var hmac = _algorithmFactory(key);

		var hash = hmac.ComputeHash(data);

		return [.. hash, .. data];
	}

	#endregion

	#region Verify

	/// <summary>
	///     Verifies a combined HMAC signature and data, and returns the data as a string using the supplied encoding.
	/// </summary>
	/// <param name="combinedData">The combined HMAC signature and data.</param>
	/// <param name="encoding">encoding to use for decoding the data</param>
	/// <param name="key">key that was used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<string> Verify(byte[] combinedData, Encoding encoding, byte[] key)
	{
		var (data, isValid) = Verify(combinedData, key);
		return SigningVerificationResult.Create(encoding.GetString(data), isValid);
	}

	/// <summary>
	///     Verifies a combined HMAC signature and data, and returns the data.
	/// </summary>
	/// <param name="combinedData">The combined HMAC signature and data.</param>
	/// <param name="key">key that was used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<byte[]> Verify(byte[] combinedData, byte[] key)
	{
		using var hmac = _algorithmFactory(key);

		var hashLength = hmac.HashSize / 8;
		var signedHmac = combinedData[..hashLength];
		var data = combinedData[hashLength..];

		var computedHmac = hmac.ComputeHash(data);
		var isValid = CryptographicOperations.FixedTimeEquals(computedHmac, signedHmac);

		return SigningVerificationResult.Create(data, isValid);
	}

	#endregion
}