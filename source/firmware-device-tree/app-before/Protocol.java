package com.bako.ringlab;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

public final class Protocol {
    private Protocol() {}
    // shortcut: this owner's verified ring; add a pairing flow when supporting another ring.
    public static final String NAME = "ORBIT_1337";
    // shortcut: this owner's Protect+ app; update these if its package/channel changes.
    public static final String PROTECT_PACKAGE = "com.bako.wristlock";
    public static final String PROTECT_MONITOR_CHANNEL = "wristlock_monitor";
    public static final String ADDRESS = "XX:XX:XX:XX:XX:XX";
    public static final String HARDWARE = "RT11CR_V1.0";
    public static final UUID WRITE = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e");
    public static final UUID NOTIFY = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e");
    public static final UUID DEVICE_NAME = UUID.fromString("00002a00-0000-1000-8000-00805f9b34fb");
    public static final UUID HARDWARE_ID = UUID.fromString("00002a27-0000-1000-8000-00805f9b34fb");
    public static final UUID FIRMWARE_ID = UUID.fromString("00002a26-0000-1000-8000-00805f9b34fb");
    public static final UUID CCCD = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");
    public static boolean textFirmware(String value) {
        return hidFirmware(value) || standaloneFirmware(value) || "RT11CR_1.01.03_260424".equals(value) || "RT11CR_1.01.05_260424".equals(value) || "RT11CR_1.01.07_260424".equals(value) || "RT11CR_1.01.09_260424".equals(value);
    }
    public static boolean controlsFirmware(String value) { return hidFirmware(value) || standaloneFirmware(value) || "RT11CR_1.01.05_260424".equals(value) || "RT11CR_1.01.07_260424".equals(value) || "RT11CR_1.01.09_260424".equals(value); }
    public static boolean standaloneFirmware(String value){return "RT11CR_1.01.11_260424".equals(value)||tunableGestureFirmware(value);}
    public static boolean tunableGestureFirmware(String value){return "RT11CR_1.02.02_260424".equals(value)||"RT11CR_1.01.13_260424".equals(value)||"RT11CR_1.01.15_260424".equals(value);}
    public static boolean hidFirmware(String value){return "RT11CR_1.02.01_260424".equals(value);}
    public static boolean authenticatedHidOwner(int role,int level){return role==1 && (level==5 || level==8);}
    public static int notificationMask(String pkg,String category,String channel,boolean messagingStyle,boolean ongoing,boolean summary) {
        if(summary || "com.bako.ringlab".equals(pkg))return 0;
        if(PROTECT_PACKAGE.equals(pkg)) {
            if(ongoing && PROTECT_MONITOR_CHANNEL.equals(channel) && !"alarm".equals(category) && !"missed_call".equals(category))return 0;
            return 2;
        }
        if("missed_call".equals(category))return 2;
        return !ongoing && ("msg".equals(category) || messagingStyle)?1:0;
    }
    public static String alertLabel(int mask,String category,String appName) {
        if ((mask & 2) != 0) return "missed_call".equals(category) ? "CALL MISS" : "PROTECT++";
        return (mask & 1) != 0 ? normalize(appName).trim() : "";
    }
    public static String notificationShortcut(String red,String green,String last) {
        return !red.isEmpty() ? red : !green.isEmpty() ? green : !last.isEmpty() ? last : "NO ALERT";
    }
    public static int notificationSelector(boolean green,boolean red,int phase) {
        return (phase&1)==0?(red?2:green?1:0):(red&&green?1:0);
    }
    public static boolean lowBattery(int percent) { return percent >= 0 && percent <= 15; }
    public static int reconnectDelayMs(int attempt) {
        if (attempt < 0) throw new IllegalArgumentException("Invalid retry attempt");
        return (int)Math.min(60000L,3000L << Math.min(attempt,5));
    }
    public static byte[] buttonMode(int mode) {
        if (mode < 0 || mode > 3) throw new IllegalArgumentException("Invalid button mode");
        return frame(0x72, 0xf0, 4, mode);
    }
    public static byte[] frame(int command, int... args) {
        if (command < 0 || command > 255 || args.length > 14) throw new IllegalArgumentException("Invalid command");
        byte[] b = new byte[16]; b[0] = (byte) command;
        for (int i = 0; i < args.length; i++) {
            if (args[i] < 0 || args[i] > 255) throw new IllegalArgumentException("Invalid byte");
            b[i + 1] = (byte) args[i];
        }
        checksum(b); return b;
    }
    public static boolean valid(byte[] b) {
        if (b == null || b.length != 16) return false;
        int n = 0; for (int i = 0; i < 15; i++) n += b[i] & 255;
        return (n & 255) == (b[15] & 255);
    }
    private static void checksum(byte[] b) {
        int n = 0; for (int i = 0; i < 15; i++) n += b[i] & 255; b[15] = (byte)n;
    }
    public static byte[] text(String value) {
        if (value == null || value.length() < 1 || value.length() > 5) throw new IllegalArgumentException("Use one to five characters");
        byte[] b = frame(0x72, 1, 1, 1);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 32 || c > 126) throw new IllegalArgumentException("Use printable characters");
            b[i + 4] = (byte)c;
        }
        checksum(b); return b;
    }
    public static byte[] text(String value, int indicator) {
        if (indicator < 0 || indicator > 2) throw new IllegalArgumentException("Invalid indicator");
        byte[] b = text(value); b[1] = (byte)(0x80 + indicator); checksum(b); return b;
    }
    public static String normalize(String value) {
        if (value == null) return "";
        String raw = Normalizer.normalize(value, Normalizer.Form.NFKD).toUpperCase(Locale.ROOT);
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < raw.length() && result.length() < 80; i++) {
            char c = raw.charAt(i);
            if (Character.getType(c) == Character.NON_SPACING_MARK) continue;
            if (Character.isWhitespace(c)) result.append(' ');
            else if (c >= 32 && c <= 126) result.append(c);
            else if (!Character.isLowSurrogate(c)) result.append('-');
        }
        return result.toString();
    }
    public static String notificationText(boolean appOnly, String appName, String title, String body) {
        if(appOnly)return normalize(appName).trim();
        return normalize((title==null?"":title)+" "+(body==null?"":body)).trim();
    }
    public static List<String> windows(String value) {
        String text = normalize(value);
        if (text.isEmpty()) throw new IllegalArgumentException("Enter a message");
        StringBuilder cycle = new StringBuilder(text).append(' ');
        while (cycle.length() < 5) cycle.append(' ');
        String ribbon = cycle.toString() + cycle;
        List<String> windows = new ArrayList<>();
        for (int i = 0; i < cycle.length(); i++) windows.add(ribbon.substring(i, i + 5));
        return windows;
    }
    public static int glyph(char c) {
        if (c >= '0' && c <= '9') return new int[]{0x3f,6,0x5b,0x4f,0x66,0x6d,0x7d,7,0x7f,0x6f}[c-'0'];
        switch (Character.toUpperCase(c)) {
            case 0: case ' ': return 0;
            case 'A': return 0x77; case 'B': return 0x7c; case 'C': return 0x39;
            case 'D': return 0x5e; case 'E': return 0x79; case 'F': return 0x71;
            case 'G': return 0x3d; case 'H': return 0x76; case 'I': return 6;
            case 'J': return 0x1e; case 'L': return 0x38; case 'N': return 0x54;
            case 'O': return 0x3f; case 'P': return 0x73; case 'R': return 0x50;
            case 'S': return 0x6d; case 'T': return 0x78; case 'U': return 0x3e;
            case 'Y': return 0x6e; case 'Z': return 0x5b; default: return 0x40;
        }
    }
}
