namespace Cryptography.Wrappers.Encryption.Asymmetric;

public interface IAsymmetricEncryption
{
	/// <summary>
	///     Generates a new unique key pair.
	/// </summary>
	/// <returns>The key pair.</returns>
	AsymmetricKeyPair GenerateKeyPair();

	/// <summary>
	///     Encrypt the specified text using the given encoding to get the bytes, and using the given
	///     key pair.
	/// </summary>
	/// <param name="text">Text to encrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="keyPair">Key pair to use for the encryption.</param>
	byte[] Encrypt(string text, Encoding encoding, AsymmetricKeyPair keyPair);

	/// <summary>
	///     Encrypt the specified text using the given encoding to get the bytes, and using the given
	///     public key.
	/// </summary>
	/// <param name="text">Text to encrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="publicKey">Public key to use for the encryption.</param>
	byte[] Encrypt(string text, Encoding encoding, byte[] publicKey);

	/// <summary>
	///     Encrypt the specified bytes using the given key pair.
	/// </summary>
	/// <param name="bytes">Bytes to encrypt.</param>
	/// <param name="keyPair">Key pair to use for the encryption.</param>
	byte[] Encrypt(byte[] bytes, AsymmetricKeyPair keyPair);

	/// <summary>
	///     Encrypt the specified bytes using the given encryption key.
	/// </summary>
	/// <param name="bytes">Bytes to encrypt.</param>
	/// <param name="publicKey">Encryption key to use for the encryption.</param>
	byte[] Encrypt(byte[] bytes, byte[] publicKey);

	/// <summary>
	///     Decrypt the specified bytes using the key pair into a string, encoded using the
	///     given encoding.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="keyPair">Key pair to use for the decryption.</param>
	string Decrypt(byte[] bytes, Encoding encoding, AsymmetricKeyPair keyPair);

	/// <summary>
	///     Decrypt the specified bytes using the decryption key into a string, encoded using the
	///     given encoding.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="encoding">Encoding of the string.</param>
	/// <param name="privateKey">Decryption key to use for the decryption.</param>
	string Decrypt(byte[] bytes, Encoding encoding, byte[] privateKey);

	/// <summary>
	///     Decrypt the specified bytes using the given key pair.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="keyPair">Key pair to use for the decryption.</param>
	byte[] Decrypt(byte[] bytes, AsymmetricKeyPair keyPair);

	/// <summary>
	///     Decrypt the specified bytes using the given private key.
	/// </summary>
	/// <param name="bytes">Bytes to decrypt.</param>
	/// <param name="privateKey">Private key to use for the decryption.</param>
	byte[] Decrypt(byte[] bytes, byte[] privateKey);
}