package kz.ciphervault;

import java.util.Objects;

record VaultEntry(String siteName, String login, String password, String note) {
    VaultEntry {
        Objects.requireNonNull(note);
        if (siteName.isBlank() || login.isBlank() || password.isBlank()) {
            throw new IllegalArgumentException("Site, login and password are required.");
        }
    }

    @Override
    public String toString() {
        return siteName + " (" + login + ")";
    }
}
