using System.Security.Cryptography;
using HMAC = Cryptography.Wrappers.Signing.Symmetric.HMAC;

namespace Cryptography.Wrappers.UnitTests.Signing.Symmetric;

public class HMACTests
{
	[Fact]
	public void GenerateKey_CalledMultipleTimes_ReturnsUniqueValues()
	{
		// Act
		var keys = Enumerable.Range(0, 100)
			.AsParallel()
			.Select(_ => Convert.ToBase64String(HMAC.GenerateKey(() => new HMACSHA3_256())))
			.ToList();

		// Assert
		Assert.Distinct(keys, StringComparer.Ordinal);
	}

	[Fact]
	public void Sign_ByteData_CanVerify()
	{
		// Arrange
		var hmac = new HMAC();
		var data = "Hello world"u8.ToArray();
		var key = HMAC.GenerateKey();

		// Act
		var signed = hmac.Sign(data, key);

		// Assert
		var (retrievedData, isValid) = hmac.Verify(signed, key);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Sign_StringData_CanVerify()
	{
		// Arrange
		var hmac = new HMAC(key => new HMACSHA1(key));
		var data = "Hello world";
		var key = HMAC.GenerateKey(() => new HMACSHA1());

		// Act
		var signed = hmac.Sign(data, Encoding.UTF8, key);

		// Assert
		var (retrievedData, isValid) = hmac.Verify(signed, Encoding.UTF8, key);
		Assert.True(isValid);
		Assert.Equal(data, retrievedData);
	}

	[Fact]
	public void Verify_MismatchedEncoding_SignatureValidButDataScrambled()
	{
		// Arrange
		var hmac = new HMAC(key => new HMACSHA384(key));
		var data = "Hello world";
		var key = HMAC.GenerateKey(() => new HMACSHA384());
		var signed = hmac.Sign(data, Encoding.UTF8, key);

		// Act
		var (retrievedData, isValid) = hmac.Verify(signed, Encoding.UTF32, key);

		// Assert
		Assert.True(isValid);
		Assert.NotEqual(data, retrievedData);
	}
}