package kz.ciphervault;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.NoSuchFileException;

final class VaultStorage implements AutoCloseable {
    private static final int MAX_BYTES = 8 * 1024 * 1024;
    private final Path fileName;
    private final FileChannel lockChannel;

    VaultStorage(Path path) throws IOException {
        fileName = path.toAbsolutePath().normalize();
        Path lockPath = fileName.resolveSibling(fileName.getFileName() + ".lock");
        lockChannel = FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            if (lockChannel.tryLock() == null) {
                throw new IOException("Vault is already open in another process.");
            }
        } catch (OverlappingFileLockException e) {
            lockChannel.close();
            throw new IOException("Vault is already open.", e);
        } catch (IOException e) {
            lockChannel.close();
            throw e;
        }
    }

    boolean exists() throws IOException {
        try {
            Files.readAttributes(fileName, BasicFileAttributes.class);
            return true;
        } catch (NoSuchFileException e) {
            return false;
        }
    }

    byte[] load() throws IOException {
        try (InputStream input = Files.newInputStream(fileName)) {
            byte[] bytes = input.readNBytes(MAX_BYTES + 1);
            checkSize(bytes);
            return bytes;
        }
    }

    void save(byte[] bytes) throws IOException {
        checkSize(bytes);
        Path directory = fileName.getParent();
        Path temporary = Files.getFileStore(directory).supportsFileAttributeView("posix")
                ? Files.createTempFile(directory, ".vault-", ".cvault",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(directory, ".vault-", ".cvault");
        try {
            Files.write(temporary, bytes);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            Files.move(temporary, fileName, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void checkSize(byte[] bytes) throws IOException {
        if (bytes.length > MAX_BYTES) {
            throw new IOException("Vault exceeds the 8 MiB limit.");
        }
    }

    @Override
    public void close() throws IOException {
        lockChannel.close();
    }
}
