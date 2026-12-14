import java.awt.*;
import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.AncestorEvent;
import javax.swing.event.AncestorListener;

/**
 * Simple in-memory banking demo (Swing).
 * NOTE: accounts are NOT saved to disk - closing the program erases them.
 */
public class DaltansBanking extends JFrame {

    // =====================================================================
    // ACCOUNT MODEL
    // =====================================================================
    static class Account {
        static final int MAX_ATTEMPTS = 3;
        private static final int HASH_ITERATIONS = 65536;

        final String number;
        final String name;
        private final byte[] salt;      // random value so equal PINs get different hashes
        private final byte[] pinHash;   // the PIN itself is never stored
        private BigDecimal balance = BigDecimal.ZERO;   // new accounts start at 0
        private int failedAttempts = 0;

        Account(String number, String name, String pin, byte[] salt) {
            this.number = number;
            this.name = name;
            this.salt = salt;
            this.pinHash = hash(pin, salt);
        }

        boolean isLocked() { return failedAttempts >= MAX_ATTEMPTS; }

        int attemptsLeft() { return MAX_ATTEMPTS - failedAttempts; }

        /** Returns true if the PIN is right. Wrong PINs count toward the lock. */
        boolean verifyPin(String pin) {
            if (isLocked()) return false;
            // MessageDigest.isEqual compares in constant time (no timing leaks)
            if (MessageDigest.isEqual(pinHash, hash(pin, salt))) {
                failedAttempts = 0;
                return true;
            }
            failedAttempts++;
            return false;
        }

        BigDecimal getBalance() { return balance; }

        void deposit(BigDecimal amount) {
            requirePositive(amount);
            balance = balance.add(amount);
        }

        void withdraw(BigDecimal amount) {
            requirePositive(amount);
            if (amount.compareTo(balance) > 0)
                throw new IllegalArgumentException("Insufficient balance.");
            balance = balance.subtract(amount);
        }

        private static void requirePositive(BigDecimal amount) {
            if (amount.signum() <= 0)
                throw new IllegalArgumentException("Amount must be greater than 0.");
        }

        private static byte[] hash(String pin, byte[] salt) {
            PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, HASH_ITERATIONS, 256);
            try {
                return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(spec).getEncoded();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("PIN hashing is unavailable", e);
            } finally {
                spec.clearPassword();   // wipe the PIN copy from memory
            }
        }
    }

    // =====================================================================
    // BANK (ACCOUNT STORAGE + INPUT VALIDATION)
    // =====================================================================
    static class Bank {
        private final Map<String, Account> accounts = new HashMap<>();
        private final SecureRandom random = new SecureRandom();

        Account signUp(String name, String pin, String confirmPin) {
            // trim and collapse repeated spaces: "  Juan   Cruz " -> "Juan Cruz"
            name = name.trim().replaceAll("\\s+", " ");
            if (!name.matches("[\\p{L}][\\p{L} .'-]{1,49}"))
                throw new IllegalArgumentException(
                        "Enter a valid name (2-50 characters, letters only).");
            if (!pin.matches("[0-9]{4}"))
                throw new IllegalArgumentException("PIN must be exactly 4 digits.");
            if (!pin.equals(confirmPin))
                throw new IllegalArgumentException("PINs do not match.");

            // generate a unique 10-digit account number
            String number;
            do {
                number = String.valueOf(1_000_000_000L + (long) (random.nextDouble() * 9_000_000_000L));
            } while (accounts.containsKey(number));

            byte[] salt = new byte[16];
            random.nextBytes(salt);
            Account account = new Account(number, name, pin, salt);
            accounts.put(number, account);
            return account;
        }

        Account find(String number) { return accounts.get(number.trim()); }

        /** Turns text typed by the user into a safe, positive amount. */
        static BigDecimal parseAmount(String text) {
            String s = text.trim();
            if (s.isEmpty())
                throw new IllegalArgumentException("Please enter an amount.");
            // digits only, optional 1-2 decimal places, max 9 whole digits
            if (!s.matches("[0-9]{1,9}(\\.[0-9]{1,2})?"))
                throw new IllegalArgumentException(
                        "Invalid amount. Use numbers only, up to 2 decimals (e.g. 500 or 250.75).");
            BigDecimal amount = new BigDecimal(s);
            if (amount.signum() <= 0)
                throw new IllegalArgumentException("Amount must be greater than 0.");
            return amount;
        }
    }

    // =====================================================================
    // GUI FIELDS
    // =====================================================================
    private final Bank bank = new Bank();
    private Account current;                       // the logged-in account (null = nobody)

    private final CardLayout cards = new CardLayout();
    private final JPanel root = new JPanel(cards); // holds the 3 "screens"

    private final JTextField loginNumber = new JTextField(20);
    private final JPasswordField loginPin = new JPasswordField(20);
    private final JTextField signName = new JTextField(20);
    private final JPasswordField signPin = new JPasswordField(20);
    private final JPasswordField signConfirm = new JPasswordField(20);

    // NOTE: start with " " (not "") - an empty label has 0 height and later text would overlap the next row
    private final JLabel welcomeLabel = new JLabel(" ", SwingConstants.CENTER);
    private final JLabel numberLabel = new JLabel(" ", SwingConstants.CENTER);
    private final JLabel balanceLabel = new JLabel(" ", SwingConstants.CENTER);

    // "Enter" key triggers whichever button is the default on the visible screen
    private JButton loginButton;
    private JButton signUpButton;

    public DaltansBanking() {
        super("Daltan's Banking");
        setDefaultCloseOperation(EXIT_ON_CLOSE);

        root.add(buildLogin(), "login");
        root.add(buildSignUp(), "signup");
        root.add(buildDashboard(), "dashboard");
        add(root);

        pack();                                    // size window to fit its content
        setMinimumSize(new Dimension(460, getHeight()));
        setLocationRelativeTo(null);               // center on screen
        show("login");
    }

    // =====================================================================
    // SCREENS
    // =====================================================================
    private JPanel buildLogin() {
        FormPanel p = new FormPanel();
        p.addTitle("Bank Login");
        p.addField("Account Number:", loginNumber);
        p.addField("4-digit PIN:", loginPin);
        loginButton = new JButton("Log In");
        loginButton.addActionListener(e -> handleLogin());
        p.addButton(loginButton, 28);
        p.addButton(button("Create New Account (Sign Up)", () -> show("signup")), 10);
        p.end();
        return p;
    }

    private JPanel buildSignUp() {
        FormPanel p = new FormPanel();
        p.addTitle("Sign Up");
        p.addField("Full Name:", signName);
        p.addField("Create 4-digit PIN:", signPin);
        p.addField("Confirm PIN:", signConfirm);
        signUpButton = new JButton("Generate Account");
        signUpButton.addActionListener(e -> handleSignUp());
        p.addButton(signUpButton, 28);
        p.addButton(button("Back to Login", () -> show("login")), 10);
        p.end();
        return p;
    }

    private JPanel buildDashboard() {
        FormPanel p = new FormPanel();
        welcomeLabel.setFont(welcomeLabel.getFont().deriveFont(Font.BOLD, 24f));
        numberLabel.setFont(numberLabel.getFont().deriveFont(16f));
        balanceLabel.setFont(balanceLabel.getFont().deriveFont(Font.BOLD, 32f));
        p.addRow(welcomeLabel, 0);
        p.addRow(numberLabel, 12);
        p.addRow(balanceLabel, 30);
        p.addButton(button("Cash In / Deposit Funds", this::handleDeposit), 30);
        p.addButton(button("Cash Out / Withdraw", this::handleWithdraw), 10);
        p.addButton(button("Check Balance", this::handleBalanceCheck), 10);
        p.addButton(button("Log Out", this::logOut), 24);
        p.end();
        return p;
    }

    // =====================================================================
    // ACTIONS
    // =====================================================================
    private void handleSignUp() {
        try {
            Account a = bank.signUp(signName.getText(),
                    new String(signPin.getPassword()),
                    new String(signConfirm.getPassword()));

            // read-only text field so the user can select/copy the number
            JTextField generated = new JTextField(a.number);
            generated.setEditable(false);
            JOptionPane.showMessageDialog(this, new Object[]{
                    "Account created! Starting balance: " + money(BigDecimal.ZERO),
                    "Save your account number (you need it to log in):", generated},
                    "Account Generated", JOptionPane.INFORMATION_MESSAGE);

            // clear the form so the PIN does not stay on screen
            signName.setText("");
            signPin.setText("");
            signConfirm.setText("");
            loginNumber.setText(a.number);   // convenience: pre-fill login
            show("login");
            loginPin.requestFocusInWindow();
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleLogin() {
        Account a = bank.find(loginNumber.getText());
        String pin = new String(loginPin.getPassword());
        loginPin.setText("");                        // never leave the PIN in the box
        if (a == null) {
            error("Account not found.");
            return;
        }
        if (!checkPin(a, pin)) return;

        current = a;
        welcomeLabel.setText("Welcome, " + a.name);
        numberLabel.setText("Account No: " + a.number);
        hideBalance();
        show("dashboard");
    }

    private void handleDeposit() {
        String input = JOptionPane.showInputDialog(this, "Enter amount to deposit:",
                "Cash In", JOptionPane.QUESTION_MESSAGE);
        if (input == null) return;                   // user pressed Cancel
        try {
            BigDecimal amount = Bank.parseAmount(input);
            if (!confirmWithPin("Deposit " + money(amount))) return;
            current.deposit(amount);
            showBalance();
            info("Deposit successful!\nNew balance: " + money(current.getBalance()));
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleWithdraw() {
        if (current.getBalance().signum() == 0) {
            error("Your balance is 0. Please deposit first.");
            return;
        }
        String input = JOptionPane.showInputDialog(this, "Enter amount to withdraw:",
                "Cash Out", JOptionPane.QUESTION_MESSAGE);
        if (input == null) return;
        try {
            BigDecimal amount = Bank.parseAmount(input);
            if (amount.compareTo(current.getBalance()) > 0) {
                error("Insufficient balance.");
                return;
            }
            if (!confirmWithPin("Withdraw " + money(amount))) return;
            current.withdraw(amount);
            showBalance();
            info("Withdrawal successful!\nRemaining balance: " + money(current.getBalance()));
        } catch (IllegalArgumentException ex) {
            error(ex.getMessage());
        }
    }

    private void handleBalanceCheck() {
        if (!confirmWithPin("View balance")) return;
        showBalance();
        info("Your current balance is " + money(current.getBalance()));
    }

    private void logOut() {
        current = null;
        loginNumber.setText("");   // don't leave the previous user's number behind
        loginPin.setText("");
        hideBalance();
        show("login");
    }

    // =====================================================================
    // SECURITY
    // =====================================================================

    /** Asks for the PIN again before any money/balance action. */
    private boolean confirmWithPin(String action) {
        JPasswordField field = new JPasswordField(12);
        // put the cursor in the PIN box as soon as the dialog opens
        field.addAncestorListener(new AncestorListener() {
            @Override public void ancestorAdded(AncestorEvent e) {
                SwingUtilities.invokeLater(field::requestFocusInWindow);
            }
            @Override public void ancestorRemoved(AncestorEvent e) { }
            @Override public void ancestorMoved(AncestorEvent e) { }
        });
        int choice = JOptionPane.showConfirmDialog(this,
                new Object[]{"Confirm: " + action, "Enter your PIN:", field},
                "Security Confirmation", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) return false;

        boolean ok = checkPin(current, new String(field.getPassword()));
        if (!ok && current.isLocked()) logOut();     // locked -> force log out
        return ok;
    }

    /** Verifies the PIN and shows the right error message if it fails. */
    private boolean checkPin(Account a, String pin) {
        if (a.verifyPin(pin)) return true;
        error(a.isLocked()
                ? "Account locked after 3 wrong PIN attempts."
                : "Incorrect PIN. Attempts left: " + a.attemptsLeft());
        return false;
    }

    // =====================================================================
    // HELPERS
    // =====================================================================
    private void showBalance() { balanceLabel.setText(money(current.getBalance())); }

    private void hideBalance() { balanceLabel.setText("Balance: ******"); }

    /** Locale.US keeps "1,234.50" format on every computer. */
    private static String money(BigDecimal v) {
        return String.format(Locale.US, "PHP %,.2f", v);
    }

    /** Switches screen and sets which button the Enter key presses. */
    private void show(String name) {
        cards.show(root, name);
        if (name.equals("login")) getRootPane().setDefaultButton(loginButton);
        else if (name.equals("signup")) getRootPane().setDefaultButton(signUpButton);
        else getRootPane().setDefaultButton(null);
    }

    private void error(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Error", JOptionPane.ERROR_MESSAGE);
    }

    private void info(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Success", JOptionPane.INFORMATION_MESSAGE);
    }

    private static JButton button(String text, Runnable action) {
        JButton b = new JButton(text);   // plain button = uses the system's native style
        b.addActionListener(e -> action.run());
        return b;
    }

    /**
     * A panel that stacks its rows top-to-bottom, each as wide as the window.
     * Replaces GridLayout(0,1), which made every control the same giant height.
     */
    private static class FormPanel extends JPanel {

        FormPanel() {
            // BoxLayout Y_AXIS = rows are placed ONE AFTER ANOTHER, top to bottom.
            // Each row gets its own fixed height, so two rows can never draw on top of each other.
            setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
            setBorder(new EmptyBorder(32, 56, 32, 56));   // space around the edges
            add(Box.createVerticalGlue());                // pushes the content to the vertical center
        }

        /** Call after the last row - the matching glue that keeps the content centered. */
        void end() {
            add(Box.createVerticalGlue());
        }

        /**
         * Adds one row: a gap above it, then the component with a fixed height of
         * (its natural text height + extraHeight). The fixed height is what stops overlapping.
         */
        void addRow(Component c, int topGap, int extraHeight) {
            JComponent jc = (JComponent) c;
            add(Box.createVerticalStrut(topGap));
            jc.setAlignmentX(Component.LEFT_ALIGNMENT);
            int h = jc.getPreferredSize().height + extraHeight;
            jc.setPreferredSize(new Dimension(Math.max(jc.getPreferredSize().width, 320), h));
            jc.setMinimumSize(new Dimension(0, h));
            jc.setMaximumSize(new Dimension(Integer.MAX_VALUE, h));   // full width, fixed height
            add(jc);
        }

        /** Row with a default amount of padding (used for labels). */
        void addRow(Component c, int topGap) {
            addRow(c, topGap, 8);   // 8px extra height = breathing room above/below the text
        }

        void addTitle(String text) {
            JLabel l = new JLabel(text, SwingConstants.CENTER);
            l.setFont(l.getFont().deriveFont(Font.BOLD, 30f));
            addRow(l, 0, 14);
        }

        void addField(String label, JTextField field) {
            JLabel l = new JLabel(label);
            l.setFont(l.getFont().deriveFont(Font.BOLD));   // bold labels stand out from the inputs
            field.setMargin(new Insets(4, 8, 4, 8));        // space between box edge and typed text
            addRow(l, 22, 6);
            addRow(field, 6, 10);                           // taller input box
        }

        void addButton(JButton b, int topGap) {
            addRow(b, topGap, 14);                          // taller buttons
        }
    }

    /**
     * Makes every default font (labels, text fields, buttons, dialogs) bigger so text is easy to read.
     * Must run BEFORE any component is created.
     */
    private static void setGlobalFontSize(float size) {
        for (Object key : java.util.Collections.list(UIManager.getDefaults().keys())) {
            Object value = UIManager.get(key);
            if (value instanceof javax.swing.plaf.FontUIResource) {
                Font f = (Font) value;
                UIManager.put(key, new javax.swing.plaf.FontUIResource(f.deriveFont(size)));
            }
        }
    }

    public static void main(String[] args) {
        // Use the operating system's own look (Windows/macOS/GNOME) instead of Java's default "Metal" look
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // if it fails we simply keep the default look
        }
        setGlobalFontSize(16f);
        SwingUtilities.invokeLater(() -> new DaltansBanking().setVisible(true));
    }
}