package kz.ciphervault;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.SecretKey;

final class Vault {
    // CVLT + version 1. KDF settings are fixed for this file format version.
    private static final byte[] MAGIC = {'C', 'V', 'L', 'T', 1};
    private static final int HEADER_BYTES = MAGIC.length + KeyDerivation.SALT_BYTES;
    private static final int MAX_ENTRIES = 10_000;

    private final VaultStorage storage;
    private final CryptoService crypto = new CryptoService();
    private final byte[] header;
    private final SecretKey key;
    private final List<VaultEntry> entries;

    private Vault(VaultStorage storage, byte[] header, SecretKey key, List<VaultEntry> entries) {
        this.storage = storage;
        this.header = header;
        this.key = key;
        this.entries = new ArrayList<>(entries);
    }

    static Vault create(VaultStorage storage, char[] password)
            throws IOException, GeneralSecurityException {
        if (storage.exists()) {
            throw new IOException("Vault already exists.");
        }
        KeyDerivation derivation = new KeyDerivation();
        byte[] salt = derivation.generateSalt();
        byte[] header = ByteBuffer.allocate(HEADER_BYTES).put(MAGIC).put(salt).array();
        Vault vault = new Vault(storage, header, derivation.deriveKey(password, salt), List.of());
        vault.save(vault.entries);
        return vault;
    }

    static Vault open(VaultStorage storage, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] data = storage.load();
        if (data.length < HEADER_BYTES + CryptoService.OVERHEAD
                || !Arrays.equals(MAGIC, Arrays.copyOf(data, MAGIC.length))) {
            throw new IOException("Unsupported or damaged vault file.");
        }
        byte[] header = Arrays.copyOf(data, HEADER_BYTES);
        byte[] salt = Arrays.copyOfRange(header, MAGIC.length, HEADER_BYTES);
        SecretKey key = new KeyDerivation().deriveKey(password, salt);
        byte[] encrypted = Arrays.copyOfRange(data, HEADER_BYTES, data.length);
        byte[] plaintext = new CryptoService().decrypt(encrypted, key, header);
        try {
            return new Vault(storage, header, key, decode(plaintext));
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    List<VaultEntry> entries() {
        return List.copyOf(entries);
    }

    void add(VaultEntry entry) throws IOException, GeneralSecurityException {
        if (entries.size() == MAX_ENTRIES) {
            throw new IOException("Vault entry limit reached.");
        }
        List<VaultEntry> updated = new ArrayList<>(entries);
        updated.add(entry);
        save(updated);
        entries.add(entry);
    }

    void remove(int index) throws IOException, GeneralSecurityException {
        List<VaultEntry> updated = new ArrayList<>(entries);
        updated.remove(index);
        save(updated);
        entries.remove(index);
    }

    private void save(List<VaultEntry> currentEntries) throws IOException, GeneralSecurityException {
        byte[] plaintext = encode(currentEntries);
        try {
            byte[] encrypted = crypto.encrypt(plaintext, key, header);
            storage.save(ByteBuffer.allocate(header.length + encrypted.length)
                    .put(header).put(encrypted).array());
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static byte[] encode(List<VaultEntry> entries) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(entries.size());
            for (VaultEntry entry : entries) {
                writeField(output, entry.siteName());
                writeField(output, entry.login());
                writeField(output, entry.password());
                writeField(output, entry.note());
            }
            return bytes.toByteArray();
        }
    }

    private static List<VaultEntry> decode(byte[] plaintext) throws IOException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            int count = input.readInt();
            if (count < 0 || count > MAX_ENTRIES) {
                throw new IOException("Invalid entry count.");
            }
            List<VaultEntry> entries = new ArrayList<>(count);
            for (int index = 0; index < count; index++) {
                entries.add(new VaultEntry(readField(input), readField(input),
                        readField(input), readField(input)));
            }
            if (input.available() != 0) {
                throw new IOException("Unexpected bytes after the last entry.");
            }
            return entries;
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid vault entry.", e);
        }
    }

    private static void writeField(DataOutputStream output, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        output.writeInt(bytes.length);
        output.write(bytes);
    }

    private static String readField(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > input.available()) {
            throw new IOException("Invalid entry field length.");
        }
        return new String(input.readNBytes(length), StandardCharsets.UTF_8);
    }
}

