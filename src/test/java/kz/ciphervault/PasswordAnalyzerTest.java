package kz.ciphervault;

import static org.junit.jupiter.api.Assertions.*;
import java.util.List;
import org.junit.jupiter.api.Test;

class PasswordAnalyzerTest {
    private final PasswordAnalyzer analyzer = new PasswordAnalyzer();

    @Test
    void emptyCommonAndRepeatedPasswordsScoreZero() {
        assertEquals(0, analyzer.checkStrength(""));
        assertEquals(0, analyzer.checkStrength("PASSWORD123"));
        assertEquals(0, analyzer.checkStrength("aaaaaaaaaaaaaaaaaaaa"));
    }

    @Test
    void longMixedPasswordScoresHigherThanShortPassword() {
        assertEquals(1, analyzer.checkStrength("Ab3!"));
        assertEquals(4, analyzer.checkStrength("Sample!Long#Example73"));
    }

    @Test
    void detectsExactCaseSensitiveReuse() {
        List<VaultEntry> entries = List.of(new VaultEntry("example.test", "student", "Example!", ""));
        assertTrue(analyzer.checkDuplicate("Example!", entries));
        assertFalse(analyzer.checkDuplicate("example!", entries));
        assertFalse(analyzer.checkDuplicate("Example!", List.of()));
    }

    @Test
    void generatedPasswordHasAllFourCharacterGroups() {
        String password = analyzer.generatePassword();
        assertEquals(20, password.length());
        assertTrue(password.chars().anyMatch(Character::isLowerCase));
        assertTrue(password.chars().anyMatch(Character::isUpperCase));
        assertTrue(password.chars().anyMatch(Character::isDigit));
        assertTrue(password.chars().anyMatch(c -> !Character.isLetterOrDigit(c)));
        assertEquals(4, analyzer.checkStrength(password));
    }
}
