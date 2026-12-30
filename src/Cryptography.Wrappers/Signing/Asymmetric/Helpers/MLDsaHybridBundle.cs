namespace Cryptography.Wrappers.Signing.Asymmetric.Helpers;

internal class MLDsaHybridBundle
{
	private readonly byte[] _bundle;

	public MLDsaHybridBundle(byte[] bundle)
	{
		_bundle = bundle;
	}

	public MLDsaHybridBundle(byte[] data, MLDsaAlgorithms algorithm, byte[] mldsaSignature, ECCurves curve, byte[] ecdsaSignature)
	{
		var mldsaSignatureLength = mldsaSignature.Length;
		var ecdsaSignatureLength = ecdsaSignature.Length;
		var mldsaLength = sizeof(byte) + sizeof(int) + mldsaSignatureLength;
		var ecdsaLength = sizeof(byte) + sizeof(int) + ecdsaSignatureLength;

		var totalLength = data.Length + mldsaLength + ecdsaLength;

		// Format: MLDSA length, ECDSA length, MLDSA algo, ECDSA curve, MLDSA signature, ECDSA signature, data  

		_bundle = new byte[totalLength];
		var span = _bundle.AsSpan();
		BinaryPrimitives.WriteInt32LittleEndian(span, mldsaSignatureLength);
		BinaryPrimitives.WriteInt32LittleEndian(span.Slice(sizeof(int), sizeof(int)), ecdsaSignatureLength);
		var position = sizeof(int) + sizeof(int);
		_bundle[position++] = (byte)algorithm;
		_bundle[position++] = (byte)curve;

		mldsaSignature.CopyTo(_bundle, position);
		position += mldsaSignatureLength;

		ecdsaSignature.CopyTo(_bundle, position);
		position += ecdsaSignatureLength;

		data.CopyTo(_bundle, position);
	}

	public void Deconstruct(out ReadOnlySpan<byte> data, out MLDsaAlgorithms algorithm, out ReadOnlySpan<byte> mldsaSignature, out ECCurves curve, out ReadOnlySpan<byte> ecdsaSignature)
	{
		var byteSpan = _bundle.AsSpan();
		var mldsaSignatureLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan);
		var ecdsaSignatureLength = BinaryPrimitives.ReadInt32LittleEndian(byteSpan.Slice(sizeof(int), sizeof(int)));
		var position = sizeof(int) + sizeof(int);
		algorithm = (MLDsaAlgorithms)byteSpan[position++];
		curve = (ECCurves)byteSpan[position++];

		mldsaSignature = byteSpan[position..(position += mldsaSignatureLength)];
		ecdsaSignature = byteSpan[position..(position += ecdsaSignatureLength)];
		data = byteSpan[position..];
	}

	public byte[] GetBundle()
	{
		return _bundle;
	}
}