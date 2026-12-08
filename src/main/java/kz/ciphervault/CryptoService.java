package kz.ciphervault;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class CryptoService {
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BYTES = 16;
    static final int OVERHEAD = IV_BYTES + TAG_BYTES;
    private final SecureRandom random = new SecureRandom();

    byte[] encrypt(byte[] data, SecretKey key, byte[] header) throws GeneralSecurityException {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, iv));
        cipher.updateAAD(header);
        byte[] encrypted = cipher.doFinal(data);
        return ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array();
    }

    byte[] decrypt(byte[] data, SecretKey key, byte[] header) throws GeneralSecurityException {
        if (data.length < OVERHEAD) {
            throw new GeneralSecurityException("Incomplete encrypted payload.");
        }
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        byte[] iv = Arrays.copyOf(data, IV_BYTES);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, iv));
        cipher.updateAAD(header);
        return cipher.doFinal(data, IV_BYTES, data.length - IV_BYTES);
    }
}
