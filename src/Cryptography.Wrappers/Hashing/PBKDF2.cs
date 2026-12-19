using Cryptography.Wrappers.Hashing.Configurations;

namespace Cryptography.Wrappers.Hashing;

public class PBKDF2 : IPasswordHashingAlgorithm
{
	// The following constants must not be changed!
	private const int ITERATION_INDEX = 0;
	private const int SALT_INDEX = 1;
	private const int PBKDF2_INDEX = 2;
	public PBKDF2Configuration Configuration { get; } = new();

	public bool IsThisAlgorithm(string correctHash)
	{
		ArgumentNullException.ThrowIfNull(correctHash);
		ArgumentNullException.ThrowIfNull(correctHash);

		return correctHash.Split(':').Length == 3;
	}

	/// <summary>
	///     Validates an input given a hash of the correct one.
	/// </summary>
	/// <param name="input">The input to check.</param>
	/// <param name="correctHash">A hash of the correct input.</param>
	/// <returns>True if the input is correct. False otherwise.</returns>
	public bool ValidateHash(string input, string correctHash)
	{
		ArgumentNullException.ThrowIfNull(input);
		ArgumentNullException.ThrowIfNull(correctHash);

		if (!IsThisAlgorithm(correctHash))
		{
			throw new ArgumentException("correctHash is not an MD5 hash", nameof(correctHash));
		}

		// Extract the parameters from the hash
		char[] delimiter = [':'];
		var split = correctHash.Split(delimiter);
		var iterations = int.Parse(split[ITERATION_INDEX]);
		var salt = Convert.FromBase64String(split[SALT_INDEX]);
		var hash = Convert.FromBase64String(split[PBKDF2_INDEX]);

		var testHash = PerformHashing(input, salt, iterations, hash.Length);
		return CryptographicOperations.FixedTimeEquals(hash, testHash);
	}

	/// <summary>
	///     Creates a salted PBKDF2 hash of the input.
	/// </summary>
	/// <param name="input">The input to hash.</param>
	/// <returns>The hash of the input.</returns>
	public string CreateHash(string input)
	{
		ArgumentNullException.ThrowIfNull(input);

		// Generate a random salt if necessary
		var salt = RandomNumberGenerator.GetBytes(Configuration.SaltSize);

		return CreateHash(input, salt);
	}

	/// <summary>
	///     Creates a salted PBKDF2 hash of the input.
	/// </summary>
	/// <param name="input">The input to hash.</param>
	/// <param name="salt">Salt to use for the hashing.</param>
	/// <returns>The hash of the input.</returns>
	public string CreateHash(string input, byte[] salt)
	{
		ArgumentNullException.ThrowIfNull(input);
		ArgumentNullException.ThrowIfNull(salt);
		if (salt.Length == 0)
		{
			throw new ArgumentOutOfRangeException(nameof(salt), "Salt cannot be empty");
		}

		// Hash the input and encode the parameters
		var hash = PerformHashing(input, salt, Configuration.Iterations, Configuration.HashSize);
		return $"{Configuration.Iterations}:{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
	}

	/// <summary>
	///     Computes the PBKDF2-SHA256 (or whatever hashing algorithm you prefer) hash of an input.
	/// </summary>
	/// <param name="input">The input to hash.</param>
	/// <param name="salt">The salt.</param>
	/// <param name="iterations">The PBKDF2 iteration count.</param>
	/// <param name="outputBytes">The length of the hash to generate, in bytes.</param>
	/// <returns>A hash of the input.</returns>
	internal byte[] PerformHashing(string input, byte[] salt, int iterations, int outputBytes)
	{
		return Rfc2898DeriveBytes.Pbkdf2(input, salt, iterations, Configuration.HashAlgorithmName, outputBytes);
	}
}