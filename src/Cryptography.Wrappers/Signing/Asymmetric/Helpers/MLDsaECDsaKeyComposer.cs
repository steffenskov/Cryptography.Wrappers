namespace Cryptography.Wrappers.Signing.Asymmetric.Helpers;

static internal class MLDsaECDsaKeyComposer
{
	public static byte[] Compose(byte[] mldsaKey, byte[] ecdsaKey)
	{
		var ecdsaKeyLength = ecdsaKey.Length;
		var totalLength = sizeof(int) + mldsaKey.Length + ecdsaKeyLength;

		var result = new byte[totalLength];
		BinaryPrimitives.WriteInt32LittleEndian(result, ecdsaKeyLength);
		var position = sizeof(int);
		ecdsaKey.CopyTo(result, position);
		position += ecdsaKeyLength;
		mldsaKey.CopyTo(result, position);
		return result;
	}

	public static (byte[] MLDsaKey, byte[] ECDsaKey) Decompose(byte[] composedKey)
	{
		var byteSpan = composedKey.AsSpan();
		var ecdsaKeyLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan);

		var ecdsaKey = composedKey[sizeof(int)..(ecdsaKeyLength + sizeof(int))];
		var mldsaKey = composedKey[(sizeof(int) + ecdsaKeyLength)..];
		return (mldsaKey, ecdsaKey);
	}
}