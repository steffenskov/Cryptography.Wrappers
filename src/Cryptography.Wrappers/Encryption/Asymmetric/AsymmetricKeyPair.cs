namespace Cryptography.Wrappers.Encryption.Asymmetric;

/// <summary>
///     Represent a pair of matching public and private keys.
/// </summary>
public class AsymmetricKeyPair
{
	/// <summary>
	///     Initializes a new instance of the <see cref="AsymmetricKeyPair" /> class.
	/// </summary>
	/// <param name="publicKey">Public key.</param>
	/// <param name="privateKey">Private key.</param>
	public AsymmetricKeyPair(byte[] publicKey, byte[] privateKey)
	{
		ArgumentNullException.ThrowIfNull(publicKey);
		ArgumentNullException.ThrowIfNull(privateKey);
		PublicKey = publicKey;
		PrivateKey = privateKey;
	}

	/// <summary>
	///     Gets the private key.
	/// </summary>
	/// <value>The private key.</value>
	public byte[] PrivateKey { get; }

	/// <summary>
	///     Gets the public key.
	/// </summary>
	/// <value>The public key.</value>
	public byte[] PublicKey { get; }
}