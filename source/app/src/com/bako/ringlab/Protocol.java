package com.bako.ringlab;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

public final class Protocol {
    private Protocol() {}
    // shortcut: this owner's Protect+ app; update these if its package/channel changes.
    public static final String PROTECT_PACKAGE = "com.bako.wristlock";
    public static final String PROTECT_MONITOR_CHANNEL = "wristlock_monitor";
    public static final String HARDWARE = "RT11C_V1.0";
    public static final String RING_ADDRESS_PREF = "ring_address";
    public static boolean normalRingName(String name) {
        return name != null && name.toUpperCase(Locale.ROOT).matches("R11C_[0-9A-F]{4}");
    }
    public static final String STOCK_FIRMWARE = "RT11C_1.00.17_251215";
    public static boolean stockFirmware(String version) {
        return "RT11C_1.00.12_250610".equals(version) || STOCK_FIRMWARE.equals(version);
    }
    public static final String ACCESSORY_FIRMWARE = "RT11C_1.04.29_261130";
    public static final String ACCESSORY_FIRMWARE_42 = "RT11C_1.04.42_261201";
    public static final String ACCESSORY_FIRMWARE_44 = "RT11C_1.04.44_261205";
    public static final String ACCESSORY_FIRMWARE_45 = "RT11C_1.04.45_261205";
    public static final String ACCESSORY_FIRMWARE_46 = "RT11C_1.04.46_261206";
    public static final String ACCESSORY_FIRMWARE_47 = "RT11C_1.04.47_261206";
    public static final String ACCESSORY_FIRMWARE_48 = "RT11C_1.04.48_261208";
    public static final String ACCESSORY_FIRMWARE_49 = "RT11C_1.04.49_261208";
    public static final String ACCESSORY_FIRMWARE_50 = "RT11C_1.04.50_261209";
    public static final String ACCESSORY_FIRMWARE_51 = "RT11C_1.04.51_261210";
    public static final String ACCESSORY_FIRMWARE_41 = "RT11C_1.04.41_261201";
    public static final String ACCESSORY_FIRMWARE_31 = "RT11C_1.04.31_261201";
    public static final String ACCESSORY_FIRMWARE_30 = "RT11C_1.04.30_261201";
    public static final String ACCESSORY_FIRMWARE_28 = "RT11C_1.04.28_261130";
    public static final String ACCESSORY_FIRMWARE_25 = "RT11C_1.04.25_261130";
    private static final String LEGACY_ACCESSORY_FIRMWARE = "RT11C_1.04.26_261130";
    public static boolean accessoryFirmware(String version) {
        return ACCESSORY_FIRMWARE_51.equals(version) || ACCESSORY_FIRMWARE_50.equals(version) || ACCESSORY_FIRMWARE_49.equals(version) || ACCESSORY_FIRMWARE_48.equals(version) || ACCESSORY_FIRMWARE_47.equals(version) || ACCESSORY_FIRMWARE_46.equals(version) || ACCESSORY_FIRMWARE_45.equals(version) || ACCESSORY_FIRMWARE_44.equals(version) || ACCESSORY_FIRMWARE_42.equals(version) || ACCESSORY_FIRMWARE_41.equals(version) || ACCESSORY_FIRMWARE_31.equals(version) || ACCESSORY_FIRMWARE_30.equals(version) || ACCESSORY_FIRMWARE.equals(version) || ACCESSORY_FIRMWARE_28.equals(version) || LEGACY_ACCESSORY_FIRMWARE.equals(version) || ACCESSORY_FIRMWARE_25.equals(version);
    }
    public static boolean customFirmwareCandidate(String version) { return version != null && version.matches("RT11C_1\\.04\\.(2[7-9]|[3-9]\\d)_\\d{6}"); }
    public static byte[] internalLed(int mode, int speed) {
        if (mode < 0 || mode > 7 || speed < 0 || speed > 1) throw new IllegalArgumentException("Invalid light pattern");
        return frame(0x72,0x84,mode,speed);
    }
    // Exact HID protocol identities; this does not approve firmware for flashing.
    public static final String R11C_HID_FIRMWARE = "RT11C_1.04.01_251215";
    public static final String R11C_HID_FIRMWARE_02 = "RT11C_1.04.02_261128";
    public static final String R11C_HID_FIRMWARE_03 = "RT11C_1.04.03_261129";
    public static final String R11C_HID_FIRMWARE_04 = "RT11C_1.04.04_261129";
    public static final String R11C_HID_FIRMWARE_05 = "RT11C_1.04.05_261129";
    public static final String R11C_HID_FIRMWARE_06 = "RT11C_1.04.06_261129";
    public static final String R11C_HID_FIRMWARE_07 = "RT11C_1.04.07_261129";
    public static final String R11C_HID_FIRMWARE_08 = "RT11C_1.04.08_261129";
    public static final String R11C_HID_FIRMWARE_09 = "RT11C_1.04.09_261129";
    public static final String R11C_HID_FIRMWARE_10 = "RT11C_1.04.10_261130";
    public static final String R11C_HID_FIRMWARE_11 = "RT11C_1.04.11_261130";
    public static boolean supportsHidArm(String firmware) {
        return customFirmwareCandidate(firmware) || R11C_HID_FIRMWARE_04.equals(firmware) || R11C_HID_FIRMWARE_05.equals(firmware) || R11C_HID_FIRMWARE_06.equals(firmware) || R11C_HID_FIRMWARE_07.equals(firmware) || R11C_HID_FIRMWARE_08.equals(firmware) || R11C_HID_FIRMWARE_09.equals(firmware) || R11C_HID_FIRMWARE_10.equals(firmware) || R11C_HID_FIRMWARE_11.equals(firmware);
    }
    public static boolean supportedDevice(String hardware,String firmware) {
        return HARDWARE.equals(hardware) && (accessoryFirmware(firmware) || R11C_HID_FIRMWARE.equals(firmware) || R11C_HID_FIRMWARE_02.equals(firmware) || R11C_HID_FIRMWARE_03.equals(firmware) || R11C_HID_FIRMWARE_04.equals(firmware) || R11C_HID_FIRMWARE_05.equals(firmware) || R11C_HID_FIRMWARE_06.equals(firmware) || R11C_HID_FIRMWARE_07.equals(firmware) || R11C_HID_FIRMWARE_08.equals(firmware) || R11C_HID_FIRMWARE_09.equals(firmware) || R11C_HID_FIRMWARE_10.equals(firmware) || R11C_HID_FIRMWARE_11.equals(firmware));
    }
    public static final UUID WRITE = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e");
    public static final UUID NOTIFY = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e");
    public static final UUID DEVICE_NAME = UUID.fromString("00002a00-0000-1000-8000-00805f9b34fb");
    public static final UUID HARDWARE_ID = UUID.fromString("00002a27-0000-1000-8000-00805f9b34fb");
    public static final UUID FIRMWARE_ID = UUID.fromString("00002a26-0000-1000-8000-00805f9b34fb");
    public static final UUID CCCD = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");
    public static boolean textFirmware(String value) {
        return accessoryFirmware(value) || hidFirmware(value) || standaloneFirmware(value) || "RT11CR_1.01.03_260424".equals(value) || "RT11CR_1.01.05_260424".equals(value) || "RT11CR_1.01.07_260424".equals(value) || "RT11CR_1.01.09_260424".equals(value);
    }
    public static boolean controlsFirmware(String value) { return accessoryFirmware(value) || hidFirmware(value) || standaloneFirmware(value) || "RT11CR_1.01.05_260424".equals(value) || "RT11CR_1.01.07_260424".equals(value) || "RT11CR_1.01.09_260424".equals(value); }
    public static boolean standaloneFirmware(String value){return "RT11CR_1.01.11_260424".equals(value)||tunableGestureFirmware(value);}
    public static boolean tunableGestureFirmware(String value){return "RT11CR_1.02.02_260424".equals(value)||"RT11CR_1.01.13_260424".equals(value)||"RT11CR_1.01.15_260424".equals(value);}
    public static boolean hidFirmware(String value){return customFirmwareCandidate(value)||(supportedDevice(HARDWARE,value)&&!accessoryFirmware(value))||"RT11CR_1.02.01_260424".equals(value);}
    public static boolean encryptedHidOwner(int role,int level){return role==1 && (level==4 || level==5 || level==7 || level==8);}
    public static int notificationMask(String pkg,String category,String channel,boolean messagingStyle,boolean ongoing,boolean summary) {
        if(summary || "com.bako.ringlab".equals(pkg))return 0;
        if(PROTECT_PACKAGE.equals(pkg)) {
            if(ongoing && PROTECT_MONITOR_CHANNEL.equals(channel) && !"alarm".equals(category) && !"missed_call".equals(category))return 0;
            return 2;
        }
        if("missed_call".equals(category))return 2;
        return !ongoing && ("msg".equals(category) || messagingStyle)?1:0;
    }
    public static String alertLabel(int mask,String appName) {
        return (mask & 3) != 0 ? notificationText(appName) : "";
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
    /** FW50: flip the ring display 180° for opposite-hand wear (RING-only; RAM state re-sent on reconnect). */
    public static byte[] displayFlip(boolean on) { return frame(0x72, 0xf0, 5, on ? 1 : 0); }
    public static byte[] clockSync(int secondsSinceMidnight) {
        if(secondsSinceMidnight<0 || secondsSinceMidnight>=86400)throw new IllegalArgumentException("Invalid local time");
        int s=secondsSinceMidnight;
        return frame(0x72,0xf5,1,s&255,(s>>>8)&255,(s>>>16)&255,(s>>>24)&255);
    }
    public static boolean supportsReboot(String firmware) { return ACCESSORY_FIRMWARE.equals(firmware) || ACCESSORY_FIRMWARE_30.equals(firmware) || ACCESSORY_FIRMWARE_41.equals(firmware) || ACCESSORY_FIRMWARE_42.equals(firmware) || ACCESSORY_FIRMWARE_45.equals(firmware) || ACCESSORY_FIRMWARE_46.equals(firmware) || ACCESSORY_FIRMWARE_47.equals(firmware) || ACCESSORY_FIRMWARE_48.equals(firmware) || ACCESSORY_FIRMWARE_49.equals(firmware) || ACCESSORY_FIRMWARE_50.equals(firmware) || ACCESSORY_FIRMWARE_51.equals(firmware); }
    public static boolean supportsHidAutoReturn(String firmware) { return ACCESSORY_FIRMWARE_30.equals(firmware) || ACCESSORY_FIRMWARE_41.equals(firmware) || ACCESSORY_FIRMWARE_42.equals(firmware) || ACCESSORY_FIRMWARE_45.equals(firmware) || ACCESSORY_FIRMWARE_46.equals(firmware) || ACCESSORY_FIRMWARE_47.equals(firmware) || ACCESSORY_FIRMWARE_48.equals(firmware); }
    public static byte[] reboot() { return frame(0x72,0xf6); }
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
        for (int i = 0; i < raw.length() && result.length() < 25; i++) {
            char c = raw.charAt(i);
            if (Character.getType(c) == Character.NON_SPACING_MARK) continue;
            if (Character.isWhitespace(c)) result.append(' ');
            else if (c >= 32 && c <= 126) result.append(c);
            else if (!Character.isLowSurrogate(c)) result.append('-');
        }
        return result.toString();
    }
    public static String notificationText(String appName) {
        return normalize(appName).trim();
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
