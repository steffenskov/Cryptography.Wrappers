namespace Cryptography.Wrappers.Signing.Asymmetric.Helpers;

internal class MLDsaBundle
{
	private readonly byte[] _bundle;

	public MLDsaBundle(byte[] bundle)
	{
		_bundle = bundle;
	}

	public MLDsaBundle(MLDsaAlgorithms algorithm, byte[] data, byte[] signature)
	{
		var signatureLength = signature.Length;
		var totalLength = sizeof(byte) + sizeof(int) + data.Length + signature.Length;
		var position = 0;
		_bundle = new byte[totalLength];
		BinaryPrimitives.WriteInt32LittleEndian(_bundle, signatureLength);

		position += sizeof(int);
		_bundle[position++] = (byte)algorithm;

		signature.CopyTo(_bundle, position);
		position += signatureLength;

		data.CopyTo(_bundle, position);
	}

	public void Deconstruct(out MLDsaAlgorithms algorithms, out ReadOnlySpan<byte> data, out ReadOnlySpan<byte> signature)
	{
		var byteSpan = _bundle.AsSpan();
		var signatureLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan);
		var position = sizeof(int);
		algorithms = (MLDsaAlgorithms)byteSpan[position++];

		signature = byteSpan[position..(position += signatureLength)];
		data = byteSpan[position..];
	}

	public byte[] GetBundle()
	{
		return _bundle;
	}
}