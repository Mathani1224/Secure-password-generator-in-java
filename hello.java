import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class SecurePasswordGenerator {

    private static final String UPPER    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER    = "abcdefghijklmnopqrstuvwxyz";
    private static final String DIGITS   = "0123456789";
    private static final String SYMBOLS  = "!@#$%^&*()-_=+[]{}|;:,.<>/?";

    private final SecureRandom random = new SecureRandom();

    /**
     * Generate a secure password.
     *
     * @param length     Desired length of password (must be >= number of enabled categories)
     * @param useUpper   Include uppercase letters
     * @param useLower   Include lowercase letters
     * @param useDigits  Include digits
     * @param useSymbols Include symbols/punctuation
     * @return generated password
     * @throws IllegalArgumentException if no character sets are selected or length too small
     */
    public String generate(int length,
                           boolean useUpper,
                           boolean useLower,
                           boolean useDigits,
                           boolean useSymbols) {

        List<String> pools = new ArrayList<>();
        if (useUpper)  pools.add(UPPER);
        if (useLower)  pools.add(LOWER);
        if (useDigits) pools.add(DIGITS);
        if (useSymbols) pools.add(SYMBOLS);

        if (pools.isEmpty()) {
            throw new IllegalArgumentException("At least one character category must be selected.");
        }

        if (length < pools.size()) {
            throw new IllegalArgumentException(
                String.format("Length must be at least %d to include one character from each selected category.", pools.size())
            );
        }

        StringBuilder password = new StringBuilder(length);

        // 1) Ensure at least one char from each selected pool
        for (String pool : pools) {
            char ch = pool.charAt(random.nextInt(pool.length()));
            password.append(ch);
        }

        // 2) Build a combined pool for the remaining chars
        StringBuilder combined = new StringBuilder();
        for (String pool : pools) combined.append(pool);
        String combinedPool = combined.toString();

        // 3) Fill remaining length with random chars from combined pool
        for (int i = password.length(); i < length; i++) {
            char ch = combinedPool.charAt(random.nextInt(combinedPool.length()));
            password.append(ch);
        }

        // 4) Shuffle to avoid predictable positions
        List<Character> pwdChars = new ArrayList<>(password.length());
        for (char c : password.toString().toCharArray()) pwdChars.add(c);
        Collections.shuffle(pwdChars, random);

        StringBuilder finalPwd = new StringBuilder(pwdChars.size());
        for (char c : pwdChars) finalPwd.append(c);

        return finalPwd.toString();
    }

    // Simple entropy estimation (bits) — optional helper
    public double estimateEntropyBits(int length, int poolSize) {
        // entropy ≈ length * log2(poolSize)
        return length * (Math.log(poolSize) / Math.log(2));
    }

    // Example usage
    public static void main(String[] args) {
        SecurePasswordGenerator gen = new SecurePasswordGenerator();

        // Example: 16-character password with all categories
        String password = gen.generate(16, true, true, true, true);
        System.out.println("Generated password: " + password);

        // Example: 12-character password with letters + digits (no symbols)
        String pass2 = gen.generate(12, true, true, true, false);
        System.out.println("Generated password (no symbols): " + pass2);

        // Entropy example
        int poolSize = UPPER.length() + LOWER.length() + DIGITS.length() + SYMBOLS.length();
        double entropy = gen.estimateEntropyBits(16, poolSize);
        System.out.printf("Approx entropy for 16 chars from full pool: %.1f bits%n", entropy);
    }
}
