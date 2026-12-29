namespace Cryptography.Wrappers.Signing;

public readonly ref struct SigningVerificationResult<T>
	where T : allows ref struct
{
	public required T Data { get; init; }
	public required bool IsValid { get; init; }

	public void Deconstruct(out T data, out bool isValid)
	{
		data = Data;
		isValid = IsValid;
	}
}

internal struct SigningVerificationResult
{
	public static SigningVerificationResult<T> Create<T>(T data, bool isValid)
		where T : allows ref struct
	{
		return new SigningVerificationResult<T>
		{
			Data = data,
			IsValid = isValid
		};
	}
}