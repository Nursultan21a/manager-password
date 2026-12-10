package kz.ciphervault;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultTest {
    private final char[] password = "sample master passphrase".toCharArray();
    @TempDir Path directory;

    @Test
    void savesAndReopensEntriesWithoutPlaintextOnDisk() throws Exception {
        Path path = directory.resolve("test.cvault");
        VaultEntry entry = new VaultEntry("Мысал", "student@example.test", "Fake#Pass123!", "Жеке жазба");
        try (VaultStorage storage = new VaultStorage(path)) {
            Vault vault = Vault.create(storage, password);
            assertTrue(vault.entries().isEmpty());
            vault.add(entry);
            vault.add(new VaultEntry("other.example.test", "test", "Fake#Another123!", ""));
        }
        String disk = new String(Files.readAllBytes(path), StandardCharsets.ISO_8859_1);
        assertFalse(disk.contains(entry.password()));
        assertFalse(disk.contains(entry.login()));
        try (VaultStorage storage = new VaultStorage(path)) {
            List<VaultEntry> entries = Vault.open(storage, password).entries();
            assertEquals(2, entries.size());
            assertEquals(entry, entries.get(0));
        }
    }

    @Test
    void wrongPasswordDoesNotChangeExistingFile() throws Exception {
        Path path = directory.resolve("test.cvault");
        try (VaultStorage storage = new VaultStorage(path)) {
            Vault.create(storage, password);
            byte[] before = storage.load();
            assertThrows(AEADBadTagException.class,
                    () -> Vault.open(storage, "wrong".toCharArray()));
            assertArrayEquals(before, storage.load());
        }
    }

    @Test
    void refusesToCreateOverAnExistingFile() throws Exception {
        Path path = directory.resolve("test.cvault");
        Files.writeString(path, "existing file");
        try (VaultStorage storage = new VaultStorage(path)) {
            assertThrows(IOException.class, () -> Vault.create(storage, password));
            assertEquals("existing file", Files.readString(path));
        }
    }

    @Test
    void rejectsUnsupportedFileFormat() throws Exception {
        Path path = directory.resolve("test.cvault");
        Files.write(path, new byte[64]);
        try (VaultStorage storage = new VaultStorage(path)) {
            assertThrows(IOException.class, () -> Vault.open(storage, password));
        }
    }

    @Test
    void secondSessionCannotOpenLockedVault() throws Exception {
        Path path = directory.resolve("test.cvault");
        try (VaultStorage storage = new VaultStorage(path)) {
            assertThrows(IOException.class, () -> new VaultStorage(path));
        }
        try (VaultStorage storage = new VaultStorage(path)) {
            assertFalse(storage.exists());
        }
    }

    @Test
    void deletionPersistsAfterReopening() throws Exception {
        Path path = directory.resolve("delete.cvault");
        try (VaultStorage storage = new VaultStorage(path)) {
            Vault vault = Vault.create(storage, password);
            vault.add(new VaultEntry("first.test", "student", "First!Pass", ""));
            vault.add(new VaultEntry("second.test", "student", "Second!Pass", ""));
            vault.remove(0);
            assertThrows(IndexOutOfBoundsException.class, () -> vault.remove(-1));
        }
        try (VaultStorage storage = new VaultStorage(path)) {
            List<VaultEntry> entries = Vault.open(storage, password).entries();
            assertEquals(1, entries.size());
            assertEquals("second.test", entries.get(0).siteName());
        }
    }
}

