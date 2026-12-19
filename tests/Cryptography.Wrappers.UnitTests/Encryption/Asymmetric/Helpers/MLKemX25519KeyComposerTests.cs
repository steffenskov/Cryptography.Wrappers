using Cryptography.Wrappers.Encryption.Asymmetric.Helpers;

namespace Cryptography.Wrappers.UnitTests.Encryption.Asymmetric.Helpers;

public class MLKemX25519KeyComposerTests
{
	[Fact]
	public void Compose_WrongX25519KeyLength_Throws()
	{
		// Act && Assert
		var ex = Assert.Throws<ArgumentOutOfRangeException>(() => MLKemX25519KeyComposer.Compose([], [1, 2, 3]));

		Assert.Equal("The x25519Key is not 32 bytes long, you've likely flipped the argument order (Parameter 'x25519Key')", ex.Message);
	}
}