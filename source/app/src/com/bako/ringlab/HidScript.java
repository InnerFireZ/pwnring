package com.bako.ringlab;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.util.Locale;

/** Local profile compiler. No Bluetooth access; this format needs new ring firmware. */
public final class HidScript {
    public static final int ANDROID = 1, LINUX = 2, WINDOWS = 3, APPLE = 4;
    public static final int MAX_PROGRAM = 1536, MAX_SOURCE = 8192, MAX_NAME = 23;
    public static final int HEADER = 40, KEY_MS = 80, MAX_DURATION = 60000;
    public static final String DEFAULT_SOURCE = "REM Press the ring button to type once\nSTRING PWNRing 1337\nENTER";
    private HidScript() { }

    public static final class Compiled {
        private final byte[] profile;
        public final int programBytes, durationMs, keyCount;
        private Compiled(byte[] profile, int size, int duration, int keys) {
            this.profile = profile; programBytes = size; durationMs = duration; keyCount = keys;
        }
        public byte[] bytes() { return profile.clone(); }
    }

    public static void validateName(String name) {
        if (name == null || name.length() < 1 || name.length() > MAX_NAME || !name.equals(name.trim()))
            throw new IllegalArgumentException("Bluetooth name: use 1–23 characters, without spaces at the ends.");
        if (Protocol.normalRingName(name))
            throw new IllegalArgumentException("Bluetooth name: choose a name outside the ring's R11C_0000 pattern so auto-return stays safe.");
        for (int i = 0; i < name.length(); i++)
            if (name.charAt(i) < 32 || name.charAt(i) > 126)
                throw new IllegalArgumentException("Bluetooth name: use English letters, numbers or printable ASCII symbols.");
    }

    public static Compiled compile(String name, int target, String source) {
        validateName(name);
        if (target < ANDROID || target > APPLE) throw new IllegalArgumentException("Choose Android, Linux, Windows or Apple.");
        if (source == null || source.length() > MAX_SOURCE) throw new IllegalArgumentException("Script is too long (8192 characters maximum).");
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        int duration = 0, keys = 0, lineNumber = 0;
        for (String raw : source.split("\n", -1)) {
            lineNumber++;
            String line = raw.endsWith("\r") ? raw.substring(0, raw.length() - 1) : raw;
            String command = line.trim();
            if (command.isEmpty() || command.equals("REM") || command.startsWith("REM ")) continue;
            try {
                if (line.startsWith("STRING ")) {
                    String value = line.substring(7);
                    if (value.isEmpty()) throw new IllegalArgumentException("STRING needs text.");
                    for (int i = 0; i < value.length(); i++) {
                        int key = asciiKey(value.charAt(i));
                        emit(code, 1, key >> 8, key & 255); keys++; duration += KEY_MS;
                    }
                } else if (command.startsWith("DELAY ")) {
                    String number = command.substring(6);
                    if (!number.matches("[0-9]{1,5}")) throw new IllegalArgumentException("DELAY needs a whole number of milliseconds.");
                    int delay = Integer.parseInt(number);
                    if (delay < 1 || delay > 10000) throw new IllegalArgumentException("DELAY must be 1–10000 ms.");
                    emit(code, 2, delay & 255, delay >> 8); duration += delay;
                } else {
                    String[] chord = command.split("\\s+");
                    int mods = 0;
                    for (int i = 0; i < chord.length - 1; i++) {
                        int mod = modifier(chord[i]);
                        if ((mods & mod) != 0) throw new IllegalArgumentException("Repeated modifier.");
                        mods |= mod;
                    }
                    int key = namedKey(chord[chord.length - 1]);
                    emit(code, 1, mods | (key >> 8), key & 255); keys++; duration += KEY_MS;
                }
                if (duration > MAX_DURATION) throw new IllegalArgumentException("Script exceeds 60 seconds.");
            } catch (IllegalArgumentException error) {
                throw new IllegalArgumentException("Line " + lineNumber + ": " + error.getMessage());
            }
        }
        if (keys == 0) throw new IllegalArgumentException("Add at least one key or STRING command.");
        byte[] program = code.toByteArray(), profile = new byte[HEADER + program.length];
        profile[0] = 'O'; profile[1] = 'H'; profile[2] = 'I'; profile[3] = 'D';
        // shortcut: FW44 orbit_hid_valid rejects header target >3; Apple rides as the Android byte until firmware widens the range.
        profile[4] = 1; profile[5] = (byte) (target == APPLE ? ANDROID : target); profile[6] = 1; profile[7] = (byte) name.length();
        for (int i = 0; i < name.length(); i++) profile[8 + i] = (byte) name.charAt(i);
        put16(profile, 32, program.length);
        for (int i = 0; i < 4; i++) profile[34 + i] = (byte) (duration >>> (i * 8));
        System.arraycopy(program, 0, profile, HEADER, program.length);
        put16(profile, 38, crc(profile));
        return new Compiled(profile, program.length, duration, keys);
    }

    private static void emit(ByteArrayOutputStream out, int op, int a, int b) {
        if (out.size() + 3 > MAX_PROGRAM) throw new IllegalArgumentException("Script exceeds the draft 1536-byte program limit.");
        out.write(op); out.write(a); out.write(b);
    }
    private static void put16(byte[] bytes, int at, int value) { bytes[at] = (byte) value; bytes[at + 1] = (byte) (value >> 8); }
    private static int modifier(String token) {
        switch (token) {
            case "CTRL": return 1;
            case "SHIFT": return 2;
            case "ALT": return 4;
            case "GUI": return 8;
            default: throw new IllegalArgumentException("Unknown modifier: " + token);
        }
    }
    private static int namedKey(String token) {
        switch (token) {
            case "ENTER": return 40;
            case "ESC": return 41;
            case "BACKSPACE": return 42;
            case "TAB": return 43;
            case "SPACE": return 44;
            case "HOME": return 74;
            case "PAGEUP": return 75;
            case "DELETE": return 76;
            case "END": return 77;
            case "PAGEDOWN": return 78;
            case "RIGHT": return 79;
            case "LEFT": return 80;
            case "DOWN": return 81;
            case "UP": return 82;
            default:
                // Shortcut letters are key positions; only STRING applies letter case.
                if (token.length() == 1) return asciiKey(Character.toLowerCase(token.charAt(0)));
                throw new IllegalArgumentException("Unsupported command or key: " + token);
        }
    }
    private static int asciiKey(char c) {
        if (c >= 'a' && c <= 'z') return 4 + c - 'a';
        if (c >= 'A' && c <= 'Z') return 0x200 | (4 + c - 'A');
        if (c >= '1' && c <= '9') return 30 + c - '1';
        if (c == '0') return 39;
        String plain = " -=[]\\;'/.,`";
        int[] usages = {44,45,46,47,48,49,51,52,56,55,54,53};
        int i = plain.indexOf(c);
        if (i >= 0) return usages[i];
        String shifted = "_+{}|:\"?><~";
        int[] shiftUsages = {45,46,47,48,49,51,52,56,55,54,53};
        i = shifted.indexOf(c);
        if (i >= 0) return 0x200 | shiftUsages[i];
        i = "!@#$%^&*()".indexOf(c);
        if (i >= 0) return 0x200 | (i == 9 ? 39 : 30 + i);
        throw new IllegalArgumentException("Unsupported character U+" + String.format(Locale.US, "%04X", (int)c) + "; select US English on the host.");
    }
    private static int crc(byte[] bytes) {
        int crc = 0xffff;
        for (int i = 0; i < bytes.length; i++) {
            if (i == 38 || i == 39) continue;
            crc ^= bytes[i] & 255;
            for (int bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) == 1 ? 0xa001 : 0);
        }
        return crc;
    }

    public static String openUrl(String url, int target) {
        if (url == null || url.length() > 160) throw new IllegalArgumentException("URL must be at most 160 characters.");
        try {
            URI uri = new URI(url);
            if (!("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    || uri.getHost() == null || uri.getUserInfo() != null)
                throw new IllegalArgumentException("Use an http:// or https:// URL with a host and no username.");
            for (int i = 0; i < url.length(); i++) if (url.charAt(i) < 33 || url.charAt(i) > 126)
                throw new IllegalArgumentException("Use an ASCII URL without spaces or line breaks.");
        } catch (java.net.URISyntaxException error) { throw new IllegalArgumentException("Invalid URL."); }
        String open, action;
        if (target == ANDROID) { open = "DELAY 1500\nGUI B\nDELAY 1200\n"; action = "CTRL L\nDELAY 500\nSTRING " + url; }
        else if (target == APPLE) { open = "DELAY 1500\n"; action = "GUI L\nDELAY 500\nSTRING " + url; }
        // Linux: WIN+T terminal takes focus; xdg-open launches the default browser (chrome/firefox/…).
        else if (target == LINUX) { open = "DELAY 1500\nGUI T\nDELAY 1200\n"; action = "STRING xdg-open " + url; }
        // Windows: WIN+R run box opens a bare URL in the default browser; no CTRL+L equivalent.
        else if (target == WINDOWS) { open = "DELAY 1500\nGUI R\nDELAY 800\n"; action = "STRING " + url; }
        else { open = ""; action = "CTRL L\nDELAY 500\nSTRING " + url; }
        // iOS has no open-browser chord (no WIN/B equivalent): GUI=Command, Safari must already be frontmost.
        String note = target == APPLE ? "REM Apple/iOS: keep Safari open and frontmost, then tap the ring\n" : "";
        return "REM Select US English keyboard\n" + note + open + action + "\nENTER";
    }
}
