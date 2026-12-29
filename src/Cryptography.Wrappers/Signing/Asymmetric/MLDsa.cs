using Cryptography.Wrappers.Signing.Asymmetric.Helpers;

namespace Cryptography.Wrappers.Signing.Asymmetric;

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

	public SigningVerificationResult<string> Verify(byte[] combinedData, Encoding encoding, byte[] publicKey)
	{
		var (data, isValid) = Verify(combinedData, publicKey);
		return SigningVerificationResult.Create(encoding.GetString(data), isValid);
	}

	public SigningVerificationResult<ReadOnlySpan<byte>> Verify(byte[] combinedData, byte[] publicKey)
	{
		using var mldsa = System.Security.Cryptography.MLDsa.ImportSubjectPublicKeyInfo(publicKey);
		var keyAlgorithm = mldsa.Algorithm.ToEnum();
		var bundle = new MLDsaBundle(combinedData);

		var (algorithm, data, signature) = bundle;
		if (keyAlgorithm != algorithm)
		{
			throw new ArgumentException($"The bundled data used a different algorithm ({algorithm}) than the public key supplied ({keyAlgorithm}", nameof(publicKey));
		}

		return SigningVerificationResult.Create(data, mldsa.VerifyData(data, signature));
	}

	#endregion

	#region Sign

	/// <summary>
	///     Signs a data using the supplied encoding and key.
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
	///     Signs a data using the supplied encoding and key.
	/// </summary>
	/// <param name="data">data to sign</param>
	/// <param name="privateKey">private key to use for signing</param>
	/// <returns>Signature and data combined</returns>
	public byte[] Sign(byte[] data, byte[] privateKey)
	{
		using var mldsa = System.Security.Cryptography.MLDsa.ImportPkcs8PrivateKey(privateKey);
		var signature = mldsa.SignData(data);

		return new MLDsaBundle(mldsa.Algorithm.ToEnum(), data, signature).GetBundle();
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

			throw new NotSupportedException($"MLDsaAlgorithm with name {algorithm.Name} is not supported");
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
				_ => throw new NotSupportedException($"MLDsaAlgorithms value {algorithm} is not supported")
			};
		}
	}
}

#endregion