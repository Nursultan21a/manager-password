package kz.ciphervault;

import java.io.Console;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import javax.crypto.AEADBadTagException;

public final class Main {
    private final Console console;
    private final PasswordAnalyzer analyzer = new PasswordAnalyzer();

    private Main(Console console) {
        this.console = console;
    }

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null) {
            System.err.println("Open a real terminal, then run: java -jar target/ciphervault-1.0.jar");
            System.exit(1);
        }
        if (args.length > 1) {
            System.err.println("Usage: java -jar ciphervault-1.0.jar [path-to-vault]");
            System.exit(1);
        }
        Path path = Path.of(args.length == 1 ? args[0] : "vault.cvault");
        try (VaultStorage storage = new VaultStorage(path)) {
            console.printf("=== CipherVault 1.0 ===%n");
            Main app = new Main(console);
            app.showMenu(app.openVault(storage));
        } catch (AEADBadTagException e) {
            System.err.println("Could not open vault: wrong master password or modified file.");
            System.exit(1);
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            System.err.println("CipherVault: " + e.getMessage());
            System.exit(1);
        }
    }

    private Vault openVault(VaultStorage storage) throws IOException, GeneralSecurityException {
        boolean existing = storage.exists();
        char[] password = readPassword(existing ? "Master password: " : "New master password: ");
        try {
            if (existing) {
                Vault vault = Vault.open(storage, password);
                console.printf("Vault unlocked.%n");
                return vault;
            }
            if (password.length < 12 || analyzer.checkStrength(java.nio.CharBuffer.wrap(password)) < 3) {
                throw new IOException("Choose a master password of at least 12 characters rated strong.");
            }
            char[] confirmation = readPassword("Repeat master password: ");
            try {
                if (!Arrays.equals(password, confirmation)) {
                    throw new IOException("Master passwords do not match.");
                }
            } finally {
                Arrays.fill(confirmation, '\0');
            }
            Vault vault = Vault.create(storage, password);
            console.printf("Encrypted vault created.%n");
            return vault;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void showMenu(Vault vault) throws IOException, GeneralSecurityException {
        console.printf("%n1 Add entry    2 List entries    3 View entry%n");
        console.printf("4 Analyze password    5 Generate password    0 Exit%n");
        while (true) {
            String choice = console.readLine("%nChoice: ");
            if (choice == null || choice.strip().equals("0")) return;
            try {
                switch (choice.strip()) {
                    case "1" -> vault = addEntry(vault);
                    case "2" -> listEntries(vault.entries());
                    case "3" -> viewEntry(vault.entries());
                    case "4" -> {
                        char[] password = readPassword("Password to analyze: ");
                        try {
                            showAnalysis(java.nio.CharBuffer.wrap(password), vault.entries());
                        } finally {
                            Arrays.fill(password, '\0');
                        }
                    }
                    case "5" -> console.printf("Generated password: %s%n", analyzer.generatePassword());
                    default -> console.printf("Choose a number from 0 to 5.%n");
                }
            } catch (IllegalArgumentException e) {
                console.printf("%s%n", e.getMessage());
            }
        }
    }

    private Vault addEntry(Vault vault) throws IOException, GeneralSecurityException {
        String site = readLine("Site: ");
        String login = readLine("Login: ");
        char[] entered = readPassword("Password (empty to generate): ");
        try {
            String password = entered.length == 0 ? analyzer.generatePassword() : new String(entered);
            String note = readLine("Note (optional): ");
            VaultEntry entry = new VaultEntry(site, login, password, note);
            showAnalysis(password, vault.entries());
            Vault updated = vault.add(entry);
            console.printf("Entry saved to encrypted vault.%n");
            return updated;
        } finally {
            Arrays.fill(entered, '\0');
        }
    }

    private void showAnalysis(CharSequence password, List<VaultEntry> entries) {
        int score = analyzer.checkStrength(password);
        String[] labels = {"Very weak", "Weak", "Fair", "Strong", "Very strong"};
        console.printf("Strength: %d/4 (%s).%n", score, labels[score]);
        console.printf("Already used in this vault: %s.%n",
                analyzer.checkDuplicate(password, entries) ? "yes" : "no");
    }

    private void listEntries(List<VaultEntry> entries) {
        if (entries.isEmpty()) console.printf("No entries yet.%n");
        for (int index = 0; index < entries.size(); index++) {
            console.printf("%d. %s%n", index + 1, entries.get(index));
        }
    }

    private void viewEntry(List<VaultEntry> entries) throws IOException {
        listEntries(entries);
        if (entries.isEmpty()) return;
        int index;
        try {
            index = Integer.parseInt(readLine("Entry number (0 to cancel): ").strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Enter a valid entry number.");
        }
        if (index == 0) return;
        if (index < 1 || index > entries.size()) {
            throw new IllegalArgumentException("Entry number is out of range.");
        }
        VaultEntry entry = entries.get(index - 1);
        console.printf("%s%nNote: %s%n", entry, entry.note());
        if ("y".equalsIgnoreCase(readLine("Show password on screen? [y/N]: ").strip())) {
            console.printf("Password: %s%n", entry.password());
        }
    }

    private char[] readPassword(String prompt) throws IOException {
        char[] password = console.readPassword("%s", prompt);
        if (password == null) throw new IOException("Input ended.");
        return password;
    }

    private String readLine(String prompt) throws IOException {
        String line = console.readLine("%s", prompt);
        if (line == null) throw new IOException("Input ended.");
        return line;
    }
}
