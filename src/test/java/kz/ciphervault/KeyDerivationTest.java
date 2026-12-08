package kz.ciphervault;

import static org.junit.jupiter.api.Assertions.*;
import java.util.Arrays;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class KeyDerivationTest {
    private final KeyDerivation derivation = new KeyDerivation();

    @Test
    void sameInputsDeriveTheSame256BitKey() throws Exception {
        byte[] salt = derivation.generateSalt();
        char[] password = "sample master passphrase".toCharArray();
        SecretKey key = derivation.deriveKey(password, salt);
        assertEquals("AES", key.getAlgorithm());
        assertEquals(32, key.getEncoded().length);
        assertArrayEquals(key.getEncoded(), derivation.deriveKey(password, salt).getEncoded());
    }

    @Test
    void differentSaltsDeriveDifferentKeys() throws Exception {
        byte[] first = derivation.generateSalt();
        byte[] second = derivation.generateSalt();
        char[] password = "sample master passphrase".toCharArray();
        assertEquals(16, first.length);
        assertFalse(Arrays.equals(first, second));
        assertFalse(Arrays.equals(derivation.deriveKey(password, first).getEncoded(),
                derivation.deriveKey(password, second).getEncoded()));
    }
}
