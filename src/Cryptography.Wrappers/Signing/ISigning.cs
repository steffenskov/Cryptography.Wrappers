namespace Cryptography.Wrappers.Signing;

public interface ISigning<TData>
	where TData : allows ref struct
{
	byte[] Sign(string data, Encoding encoding, byte[] key);
	byte[] Sign(byte[] data, byte[] key);

	SigningVerificationResult<string> Verify(byte[] combinedData, Encoding encoding, byte[] key);
	SigningVerificationResult<TData> Verify(byte[] combinedData, byte[] key);
}