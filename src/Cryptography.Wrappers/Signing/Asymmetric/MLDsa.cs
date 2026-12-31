using Cryptography.Wrappers.Signing.Asymmetric.Helpers;

namespace Cryptography.Wrappers.Signing.Asymmetric;

/// <summary>
///     Wrapper around the ML-DSA algorithm for signing data and verifying that signature.
/// </summary>
public class MLDsa : ISigning<ReadOnlySpan<byte>>
{
	public MLDsa()
	{
		if (!System.Security.Cryptography.MLDsa.IsSupported)
		{
			throw new PlatformNotSupportedException("ML-DSA is not available on your system.");
		}
	}

	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <param name="algorithm">Algorithm to use for the key pair, determines the signature strength</param>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair(MLDsaAlgorithms algorithm)
	{
		using var mldsa = System.Security.Cryptography.MLDsa.GenerateKey(algorithm.ToImplementation());
		return new AsymmetricKeyPair(mldsa.ExportSubjectPublicKeyInfo(), mldsa.ExportPkcs8PrivateKey());
	}

	#region Verification

	/// <summary>
	///     Verifies a combined ML-DSA signature and data, and returns the data as a string using the supplied encoding.
	/// </summary>
	/// <param name="combinedData">The combined ML-DSA signature and data.</param>
	/// <param name="encoding">encoding to use for decoding the data</param>
	/// <param name="publicKey">public key corresponding to the private key used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<string> Verify(byte[] combinedData, Encoding encoding, byte[] publicKey)
	{
		var (data, isValid) = Verify(combinedData, publicKey);
		return SigningVerificationResult.Create(encoding.GetString(data), isValid);
	}

	/// <summary>
	///     Verifies a combined ML-DSA signature and data, and returns the data.
	/// </summary>
	/// <param name="combinedData">The combined ML-DSA signature and data.</param>
	/// <param name="publicKey">public key corresponding to the private key used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<ReadOnlySpan<byte>> Verify(byte[] combinedData, byte[] publicKey)
	{
		var bundle = new MLDsaBundle(combinedData);
		var (data, algorithm, signature) = bundle;
		var isValid = Verify(data, algorithm, signature, publicKey);

		return SigningVerificationResult.Create(data, isValid);
	}

	internal bool Verify(ReadOnlySpan<byte> data, MLDsaAlgorithms algorithm, ReadOnlySpan<byte> signature, byte[] publicKey)
	{
		using var mldsa = System.Security.Cryptography.MLDsa.ImportSubjectPublicKeyInfo(publicKey);
		var keyAlgorithm = mldsa.Algorithm.ToEnum();

		if (keyAlgorithm != algorithm)
		{
			throw new ArgumentException($"The combined data used a different algorithm ({algorithm}) than the public key supplied ({keyAlgorithm})", nameof(publicKey));
		}

		return mldsa.VerifyData(data, signature);
	}

	#endregion

	#region Sign

	/// <summary>
	///     Signs data using the supplied encoding and key.
	/// </summary>
	/// <param name="data">data to sign</param>
	/// <param name="encoding">encoding to use for signing</param>
	/// <param name="privateKey">private key to use for signing</param>
	/// <returns>Signature and data combined</returns>
	public byte[] Sign(string data, Encoding encoding, byte[] privateKey)
	{
		var encodedData = encoding.GetBytes(data);

		return Sign(encodedData, privateKey);
	}

	/// <summary>
	///     Signs data using the supplied encoding and key.
	/// </summary>
	/// <param name="data">data to sign</param>
	/// <param name="privateKey">private key to use for signing</param>
	/// <returns>Signature and data combined</returns>
	public byte[] Sign(byte[] data, byte[] privateKey)
	{
		var (signature, algorithm) = SignWithoutBundling(data, privateKey);

		return new MLDsaBundle(data, algorithm, signature).GetBundle();
	}

	internal (byte[] Signature, MLDsaAlgorithms Algorithm) SignWithoutBundling(byte[] data, byte[] privateKey)
	{
		using var mldsa = System.Security.Cryptography.MLDsa.ImportPkcs8PrivateKey(privateKey);
		var signature = mldsa.SignData(data);

		return (signature, mldsa.Algorithm.ToEnum());
	}

	#endregion
}

#region Extensions

static file class Extensions
{
	extension(MLDsaAlgorithm algorithm)
	{
		public MLDsaAlgorithms ToEnum()
		{
			if (algorithm == MLDsaAlgorithm.MLDsa44)
			{
				return MLDsaAlgorithms.MLDsa44;
			}

			if (algorithm == MLDsaAlgorithm.MLDsa65)
			{
				return MLDsaAlgorithms.MLDsa65;
			}

			if (algorithm == MLDsaAlgorithm.MLDsa87)
			{
				return MLDsaAlgorithms.MLDsa87;
			}

			throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm.Name, $"MLDsaAlgorithm with name {algorithm.Name} is not supported");
		}
	}

	extension(MLDsaAlgorithms algorithm)
	{
		public MLDsaAlgorithm ToImplementation()
		{
			return algorithm switch
			{
				MLDsaAlgorithms.MLDsa44 => MLDsaAlgorithm.MLDsa44,
				MLDsaAlgorithms.MLDsa65 => MLDsaAlgorithm.MLDsa65,
				MLDsaAlgorithms.MLDsa87 => MLDsaAlgorithm.MLDsa87,
				_ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"MLDsaAlgorithms value {algorithm} is not supported")
			};
		}
	}
}

#endregion