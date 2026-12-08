package kz.ciphervault;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class KeyDerivation {
    static final int SALT_BYTES = 16;
    private static final int ITERATIONS = 600_000;
    private final SecureRandom random = new SecureRandom();

    byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        return salt;
    }

    SecretKey deriveKey(char[] password, byte[] salt) throws GeneralSecurityException {
        if (salt.length != SALT_BYTES) {
            throw new IllegalArgumentException("Invalid salt size.");
        }
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try {
            byte[] bytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(bytes, "AES");
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }
}
