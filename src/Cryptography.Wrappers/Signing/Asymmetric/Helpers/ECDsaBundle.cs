namespace Cryptography.Wrappers.Signing.Asymmetric.Helpers;

internal class ECDsaBundle
{
	private readonly byte[] _bundle;

	public ECDsaBundle(byte[] bundle)
	{
		_bundle = bundle;
	}

	public ECDsaBundle(byte[] data, ECCurves curve, byte[] signature)
	{
		var signatureLength = signature.Length;
		var totalLength = sizeof(byte) + sizeof(int) + data.Length + signature.Length;
		var position = 0;
		_bundle = new byte[totalLength];
		BinaryPrimitives.WriteInt32LittleEndian(_bundle, signatureLength);

		position += sizeof(int);
		_bundle[position++] = (byte)curve;

		signature.CopyTo(_bundle, position);
		position += signatureLength;

		data.CopyTo(_bundle, position);
	}

	public void Deconstruct(out ReadOnlySpan<byte> data, out ECCurves curve, out ReadOnlySpan<byte> signature)
	{
		var byteSpan = _bundle.AsSpan();
		var signatureLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan);
		var position = sizeof(int);
		curve = (ECCurves)byteSpan[position++];

		signature = byteSpan[position..(position += signatureLength)];
		data = byteSpan[position..];
	}

	public byte[] GetBundle()
	{
		return _bundle;
	}
}