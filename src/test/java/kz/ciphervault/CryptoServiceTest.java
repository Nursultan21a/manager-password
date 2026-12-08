package kz.ciphervault;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

class CryptoServiceTest {
    private final CryptoService crypto = new CryptoService();
    private final SecretKey key = new SecretKeySpec(new byte[32], "AES");
    private final byte[] header = {1, 2, 3};
    private final byte[] message = "Қазақша мәтін".getBytes(StandardCharsets.UTF_8);

    @Test
    void roundTripPreservesUtf8Bytes() throws Exception {
        assertArrayEquals(message, crypto.decrypt(crypto.encrypt(message, key, header), key, header));
    }

    @Test
    void repeatedEncryptionCreatesFreshIv() throws Exception {
        byte[] first = crypto.encrypt(message, key, header);
        byte[] second = crypto.encrypt(message, key, header);
        assertFalse(Arrays.equals(Arrays.copyOf(first, 12), Arrays.copyOf(second, 12)));
    }

    @Test
    void rejectsEditedCiphertext() throws Exception {
        byte[] encrypted = crypto.encrypt(message, key, header);
        encrypted[12] ^= 1;
        assertThrows(AEADBadTagException.class, () -> crypto.decrypt(encrypted, key, header));
    }

    @Test
    void rejectsEditedHeader() throws Exception {
        byte[] encrypted = crypto.encrypt(message, key, header);
        assertThrows(AEADBadTagException.class, () -> crypto.decrypt(encrypted, key, new byte[]{4}));
    }

    @Test
    void rejectsTruncatedPayload() {
        assertThrows(GeneralSecurityException.class, () -> crypto.decrypt(new byte[3], key, header));
    }
}
