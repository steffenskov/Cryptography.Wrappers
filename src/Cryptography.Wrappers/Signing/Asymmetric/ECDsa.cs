using Cryptography.Wrappers.Signing.Asymmetric.Helpers;

namespace Cryptography.Wrappers.Signing.Asymmetric;

/// <summary>
///     Wrapper around the ECDSA algorithm for signing data and verifying that signature.
/// </summary>
public class ECDsa : ISigning<ReadOnlySpan<byte>>
{
	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <param name="curve">Curve to use for the key pair, determines the signature strength</param>
	/// <returns>The key pair.</returns>
	public AsymmetricKeyPair GenerateKeyPair(ECCurves curve)
	{
		using var ecdsa = System.Security.Cryptography.ECDsa.Create(curve.ToImplementation());
		return new AsymmetricKeyPair(ecdsa.ExportSubjectPublicKeyInfo(), ecdsa.ExportPkcs8PrivateKey());
	}

	#region Verification

	/// <summary>
	///     Verifies a combined ECDSA signature and data, and returns the data as a string using the supplied encoding.
	/// </summary>
	/// <param name="combinedData">The combined ECDSA signature and data.</param>
	/// <param name="encoding">encoding to use for decoding the data</param>
	/// <param name="publicKey">public key corresponding to the private key used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<string> Verify(byte[] combinedData, Encoding encoding, byte[] publicKey)
	{
		var (data, isValid) = Verify(combinedData, publicKey);
		return SigningVerificationResult.Create(encoding.GetString(data), isValid);
	}

	/// <summary>
	///     Verifies a combined ECDSA signature and data, and returns the data.
	/// </summary>
	/// <param name="combinedData">The combined ECDSA signature and data.</param>
	/// <param name="publicKey">public key corresponding to the private key used for signing</param>
	/// <returns>Verification answer as well as data</returns>
	public SigningVerificationResult<ReadOnlySpan<byte>> Verify(byte[] combinedData, byte[] publicKey)
	{
		var bundle = new ECDsaBundle(combinedData);
		var (data, curve, signature) = bundle;
		var isValid = Verify(data, curve, signature, publicKey);

		return SigningVerificationResult.Create(data, isValid);
	}

	internal bool Verify(ReadOnlySpan<byte> data, ECCurves curve, ReadOnlySpan<byte> signature, byte[] publicKey)
	{
		using var ecdsa = System.Security.Cryptography.ECDsa.Create();
		ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
		var parameters = ecdsa.ExportParameters(false);
		var keyCurve = parameters.Curve.ToEnum();

		if (keyCurve != curve)
		{
			throw new ArgumentException($"The combined data used a different curve ({curve}) than the public key supplied ({keyCurve})", nameof(publicKey));
		}

		return ecdsa.VerifyData(data, signature, curve.DeriveHashAlgorithm());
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
		var (signature, curve) = SignWithoutBundling(data, privateKey);

		return new ECDsaBundle(data, curve, signature).GetBundle();
	}

	internal (byte[] Signature, ECCurves Curve) SignWithoutBundling(byte[] data, byte[] privateKey)
	{
		using var ecdsa = System.Security.Cryptography.ECDsa.Create();
		ecdsa.ImportPkcs8PrivateKey(privateKey, out _);

		var parameters = ecdsa.ExportParameters(false);
		var curve = parameters.Curve.ToEnum();
		var signature = ecdsa.SignData(data, curve.DeriveHashAlgorithm());

		return (signature, curve);
	}

	#endregion
}

#region Extensions

static file class Extensions
{
	extension(Oid oid)
	{
		private bool EqualsOid(Oid other)
		{
			return oid.Value == other.Value;
		}
	}

	extension(ECCurve curve)
	{
		public ECCurves ToEnum()
		{
			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP160r1.Oid))
			{
				return ECCurves.BrainpoolP160r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP160t1.Oid))
			{
				return ECCurves.BrainpoolP160t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP192r1.Oid))
			{
				return ECCurves.BrainpoolP192r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP192t1.Oid))
			{
				return ECCurves.BrainpoolP192t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP224r1.Oid))
			{
				return ECCurves.BrainpoolP224r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP224t1.Oid))
			{
				return ECCurves.BrainpoolP224t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP256r1.Oid))
			{
				return ECCurves.BrainpoolP256r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP256t1.Oid))
			{
				return ECCurves.BrainpoolP256t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP320r1.Oid))
			{
				return ECCurves.BrainpoolP320r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP320t1.Oid))
			{
				return ECCurves.BrainpoolP320t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP384r1.Oid))
			{
				return ECCurves.BrainpoolP384r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP384t1.Oid))
			{
				return ECCurves.BrainpoolP384t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP512r1.Oid))
			{
				return ECCurves.BrainpoolP512r1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.brainpoolP512t1.Oid))
			{
				return ECCurves.BrainpoolP512t1;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.nistP256.Oid))
			{
				return ECCurves.NistP256;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.nistP384.Oid))
			{
				return ECCurves.NistP384;
			}

			if (curve.Oid.EqualsOid(ECCurve.NamedCurves.nistP521.Oid))
			{
				return ECCurves.NistP521;
			}

			throw new ArgumentOutOfRangeException(nameof(curve), curve, $"ECCurve with value {curve.Oid.Value} and name {curve.Oid.FriendlyName} is not supported");
		}
	}

	extension(ECCurves curve)
	{
		public HashAlgorithmName DeriveHashAlgorithm()
		{
			return curve switch
			{
				// 128-bit security level (curves <= 256 bits)
				ECCurves.BrainpoolP160r1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP160t1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP192r1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP192t1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP224r1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP224t1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP256r1 => HashAlgorithmName.SHA256,
				ECCurves.BrainpoolP256t1 => HashAlgorithmName.SHA256,
				ECCurves.NistP256 => HashAlgorithmName.SHA256,

				// 192-bit security level (curves <= 384 bits)
				// P320 is included here as it exceeds the 256-bit threshold
				ECCurves.BrainpoolP320r1 => HashAlgorithmName.SHA384,
				ECCurves.BrainpoolP320t1 => HashAlgorithmName.SHA384,
				ECCurves.BrainpoolP384r1 => HashAlgorithmName.SHA384,
				ECCurves.BrainpoolP384t1 => HashAlgorithmName.SHA384,
				ECCurves.NistP384 => HashAlgorithmName.SHA384,

				// 256-bit security level (curves >= 512 bits)
				ECCurves.BrainpoolP512r1 => HashAlgorithmName.SHA512,
				ECCurves.BrainpoolP512t1 => HashAlgorithmName.SHA512,
				ECCurves.NistP521 => HashAlgorithmName.SHA512,

				_ => throw new ArgumentOutOfRangeException(nameof(curve), curve, $"ECCurves value {curve} is not supported")
			};
		}

		public ECCurve ToImplementation()
		{
			return curve switch
			{
				ECCurves.BrainpoolP160r1 => ECCurve.NamedCurves.brainpoolP160r1,
				ECCurves.BrainpoolP160t1 => ECCurve.NamedCurves.brainpoolP160t1,
				ECCurves.BrainpoolP192r1 => ECCurve.NamedCurves.brainpoolP192r1,
				ECCurves.BrainpoolP192t1 => ECCurve.NamedCurves.brainpoolP192t1,
				ECCurves.BrainpoolP224r1 => ECCurve.NamedCurves.brainpoolP224r1,
				ECCurves.BrainpoolP224t1 => ECCurve.NamedCurves.brainpoolP224t1,
				ECCurves.BrainpoolP256r1 => ECCurve.NamedCurves.brainpoolP256r1,
				ECCurves.BrainpoolP256t1 => ECCurve.NamedCurves.brainpoolP256t1,
				ECCurves.BrainpoolP320r1 => ECCurve.NamedCurves.brainpoolP320r1,
				ECCurves.BrainpoolP320t1 => ECCurve.NamedCurves.brainpoolP320t1,
				ECCurves.BrainpoolP384r1 => ECCurve.NamedCurves.brainpoolP384r1,
				ECCurves.BrainpoolP384t1 => ECCurve.NamedCurves.brainpoolP384t1,
				ECCurves.BrainpoolP512r1 => ECCurve.NamedCurves.brainpoolP512r1,
				ECCurves.BrainpoolP512t1 => ECCurve.NamedCurves.brainpoolP512t1,
				ECCurves.NistP256 => ECCurve.NamedCurves.nistP256,
				ECCurves.NistP384 => ECCurve.NamedCurves.nistP384,
				ECCurves.NistP521 => ECCurve.NamedCurves.nistP521,
				_ => throw new ArgumentOutOfRangeException(nameof(curve), curve, $"ECCurves value {curve} is not supported")
			};
		}
	}
}

#endregion