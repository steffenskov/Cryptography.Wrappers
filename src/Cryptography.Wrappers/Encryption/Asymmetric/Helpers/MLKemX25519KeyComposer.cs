namespace Cryptography.Wrappers.Encryption.Asymmetric.Helpers;

static internal class MLKemX25519KeyComposer
{
	public static byte[] Compose(byte[] mlKemKey, byte[] x25519Key)
	{
		if (x25519Key.Length != 32)
		{
			throw new ArgumentOutOfRangeException(nameof(x25519Key), "the x25519Key is not 32 bytes long, you've likely flipped the argument order");
		}

		return [.. x25519Key, .. mlKemKey];
	}

	public static (byte[] MLKemKey, byte[] X25519Key) Decompose(byte[] composedKey)
	{
		var x25519Key = composedKey[..32];
		var mlKemKey = composedKey[32..];
		return (mlKemKey, x25519Key);
	}
}