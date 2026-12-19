using System.Buffers.Binary;

namespace Cryptography.Wrappers.Encryption.Asymmetric.Helpers;

internal class MLKemBundle
{
	private readonly byte[] _bundle;

	public MLKemBundle(byte[] bundle)
	{
		_bundle = bundle;
	}

	public MLKemBundle(int cipherLength, byte[] cipherText, byte[] ephemeralPublicKey, byte outputLength, byte[] encryptedBytes)
	{
		var totalLength = sizeof(int) + cipherText.Length + ephemeralPublicKey.Length + sizeof(byte) + encryptedBytes.Length;
		var position = 0;
		_bundle = new byte[totalLength];

		BinaryPrimitives.WriteInt32LittleEndian(_bundle, cipherLength);
		position += sizeof(int);

		cipherText.CopyTo(_bundle, position);
		position += cipherText.Length;

		ephemeralPublicKey.CopyTo(_bundle, position);
		position += ephemeralPublicKey.Length;

		_bundle[position] = outputLength;
		position += sizeof(byte);

		encryptedBytes.CopyTo(_bundle, position);
	}

	public void Deconstruct(out ReadOnlySpan<byte> cipherText, out byte[] ephemeralPublicKey, out byte outputLength, out ReadOnlySpan<byte> encryptedBytes)
	{
		var byteSpan = _bundle.AsSpan();
		var cipherLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan);
		var position = sizeof(int);

		cipherText = byteSpan[position..(position += cipherLength)];

		ephemeralPublicKey = byteSpan[position..(position += 32)].ToArray(); // ephemeralPublicKey is an x25519 key, which is always 32 bytes
		outputLength = byteSpan[position++];
		encryptedBytes = byteSpan[position..];
	}

	public byte[] GetBundle()
	{
		return _bundle;
	}
}