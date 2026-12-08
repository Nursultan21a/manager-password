package kz.ciphervault;

import java.security.SecureRandom;
import java.util.Collection;
import java.util.Set;

final class PasswordAnalyzer {
    private static final Set<String> COMMON = Set.of(
            "password", "password123", "qwerty", "qwerty123", "123456", "12345678",
            "123456789", "admin", "admin123", "letmein", "iloveyou", "qwertyuiop");
    private static final String LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SYMBOLS = "!@#$%&*+-=?";
    private static final String ALPHABET = LETTERS + DIGITS + SYMBOLS;
    private final SecureRandom random = new SecureRandom();

    int checkStrength(CharSequence password) {
        int length = Character.codePointCount(password, 0, password.length());
        if (length == 0 || password.codePoints().allMatch(Character::isWhitespace)
                || COMMON.stream().anyMatch(word -> matchesCommon(password, word))
                || password.codePoints().distinct().limit(2).count() <= 1) {
            return 0;
        }
        if (length < 8) {
            return 1;
        }
        int variety = 0;
        if (password.codePoints().anyMatch(Character::isLowerCase)) variety++;
        if (password.codePoints().anyMatch(Character::isUpperCase)) variety++;
        if (password.codePoints().anyMatch(Character::isDigit)) variety++;
        if (password.codePoints().anyMatch(c -> !Character.isLetterOrDigit(c)
                && !Character.isWhitespace(c))) variety++;
        if (length >= 20 || (length >= 16 && variety >= 3)) return 4;
        if (length >= 14 || (length >= 12 && variety >= 3)) return 3;
        return 2;
    }

    private boolean matchesCommon(CharSequence password, String word) {
        if (password.length() != word.length()) return false;
        for (int index = 0; index < word.length(); index++) {
            if (Character.toLowerCase(password.charAt(index)) != word.charAt(index)) return false;
        }
        return true;
    }

    boolean checkDuplicate(CharSequence password, Collection<VaultEntry> entries) {
        return entries.stream().anyMatch(entry -> entry.password().contentEquals(password));
    }

    String generatePassword() {
        while (true) {
            StringBuilder result = new StringBuilder(20);
            for (int index = 0; index < 20; index++) {
                result.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            String candidate = result.toString();
            if (candidate.chars().anyMatch(Character::isUpperCase)
                    && candidate.chars().anyMatch(Character::isLowerCase)
                    && candidate.chars().anyMatch(Character::isDigit)
                    && candidate.chars().anyMatch(c -> SYMBOLS.indexOf(c) >= 0)) {
                return candidate;
            }
        }
    }
}
