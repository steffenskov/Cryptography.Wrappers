using Cryptography.Wrappers.Signing.Asymmetric.Helpers;

namespace Cryptography.Wrappers.Signing.Asymmetric;

/// <summary>
///     Wrapper around the ML-DSA + ECDSA algorithms for signing data and verifying that signature.
///     Data is signing with both algorithms, and both signatures are verified. This hybrid setup is inspired by the
///     Post-Quantum Extended Diffie–Hellman approach for encryption.
/// </summary>
public class MLDsaHybrid : ISigning<ReadOnlySpan<byte>>
{
	public MLDsaHybrid()
	{
		if (!System.Security.Cryptography.MLDsa.IsSupported)
		{
			throw new PlatformNotSupportedException("ML-DSA is not available on your system.");
		}
	}

	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <param name="strength">The intended strength of the signature</param>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair(MLDsaHybridStrengths strength)
	{
		var (algorithm, curve) = strength.Deconstruct();
		return GenerateKeyPair(algorithm, curve);
	}

	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <param name="algorithm">Algorithm to use for the ML-DSA part of the key pair, determines the signature strength</param>
	/// <param name="curve">Curve to use for the ECDSA part of the key pair, determines the signature strength</param>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair(MLDsaAlgorithms algorithm, ECCurves curve)
	{
		var mldsa = new MLDsa();
		var mldsaKeyPair = mldsa.GenerateKeyPair(algorithm);

		var ecdsa = new ECDsa();
		var ecdsaKeyPair = ecdsa.GenerateKeyPair(curve);

		var combinedPublicKey = MLDsaECDsaKeyComposer.Compose(mldsaKeyPair.PublicKey, ecdsaKeyPair.PublicKey);
		var combinedPrivateKey = MLDsaECDsaKeyComposer.Compose(mldsaKeyPair.PrivateKey, ecdsaKeyPair.PrivateKey);

		return new AsymmetricKeyPair(combinedPublicKey, combinedPrivateKey);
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
		var mldsa = new MLDsa();
		var ecdsa = new ECDsa();

		var (mldsaKey, ecdsaKey) = MLDsaECDsaKeyComposer.Decompose(publicKey);
		var bundle = new MLDsaHybridBundle(combinedData);

		var (data, algorithm, mldsaSignature, curve, ecdsaSignature) = bundle;
		var isMldsaValid = mldsa.Verify(data, algorithm, mldsaSignature, mldsaKey);
		var isEcdsaValid = ecdsa.Verify(data, curve, ecdsaSignature, ecdsaKey);

		return SigningVerificationResult.Create(data, isMldsaValid && isEcdsaValid);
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
		var mldsa = new MLDsa();
		var ecdsa = new ECDsa();

		var (mldsaKey, ecdsaKey) = MLDsaECDsaKeyComposer.Decompose(privateKey);

		var (mldsaSignature, algorithm) = mldsa.SignWithoutBundling(data, mldsaKey);
		var (ecdsaSignature, curve) = ecdsa.SignWithoutBundling(data, ecdsaKey);

		return new MLDsaHybridBundle(data, algorithm, mldsaSignature, curve, ecdsaSignature).GetBundle();
	}

	#endregion
}

#region Extensions

static file class Extensions
{
	extension(MLDsaHybridStrengths strength)
	{
		internal (MLDsaAlgorithms algorithm, ECCurves curve) Deconstruct()
		{
			return strength switch
			{
				MLDsaHybridStrengths.Low => (MLDsaAlgorithms.MLDsa44, ECCurves.NistP256),
				MLDsaHybridStrengths.Medium => (MLDsaAlgorithms.MLDsa65, ECCurves.NistP384),
				MLDsaHybridStrengths.High => (MLDsaAlgorithms.MLDsa87, ECCurves.NistP521),
				_ => throw new ArgumentOutOfRangeException(nameof(strength), strength, $"MLDsaHybridStrengths value {strength} is not supported")
			};
		}
	}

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