package com.bako.pwnringstockprobe;

import com.bako.ringlab.Protocol;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;

final class ProbePlan {
    static final String FIRMWARE = "RT11C_1.00.12_250610";
    private static final int ANCHOR_ADDRESS = 0x826400;
    private static final int LITERAL_ADDRESS = 0x4b00;
    private static final int POINTER_ADDRESS = 0x2016ac;
    private static final int[][] SPECS = {
        {ANCHOR_ADDRESS, 256}, {LITERAL_ADDRESS, 256}, {POINTER_ADDRESS, 4},
        {0x13160, 64}, {0x132a8, 16}, {0x13850, 96}, {0x13c10, 8}, {0xfcf6, 64}, {0x201580, 8}, {0x20037d, 1}, {0x200484, 4}, {0x10014, 4}, {0x3f97a, 64}, {0x3f9d0, 64}
    };
    private static final String ANCHOR = "0048004765668200c046c04600f016f810b5642902d116f037fc10bd782902d116f068fc10bd732902d117f0d9fd10bd002010bd1fb516f03bfd1fbd03488546fff7f8ff00f0a0fa1af4b6f20038200010b5b14ab149b24819f4f6f1b14ab249b24819f4f1f1b249b24819f453f210bd10b5b14ab149b24819f4e6f1b14ab249b24819f4e1f1b249b24819f443f210bd70b50546def786df0446af49e2f7f1da002817d0e800ad49001940184069002810d02846e2f715db04462946e2f7e1da002807d0a088a84203d1a3480b30854201d3002070bde0690121084370bda049002809d0012809d0022809d0032802d17d20c000486070476420fbe7c820f9e7";
    private static final HashMap<Integer, byte[]> seen = new HashMap<>();
    private static final HashMap<Integer, Integer> counts = new HashMap<>();

    static int word(byte[] p, int offset) {
        return (p[offset]&255) | ((p[offset+1]&255)<<8)
            | ((p[offset+2]&255)<<16) | ((p[offset+3]&255)<<24);
    }
    static int address(byte[] p) {
        return (p[1]&255)<<24 | (p[2]&255)<<16 | (p[3]&255)<<8 | (p[4]&255);
    }
    static int length(byte[] p) {
        return (p[5]&255)<<24 | (p[6]&255)<<16 | (p[7]&255)<<8 | (p[8]&255);
    }
    static byte[] request(int address, int length) {
        return Protocol.frame(0xc0, address>>>24, (address>>>16)&255,
            (address>>>8)&255, address&255, length>>>24, (length>>>16)&255,
            (length>>>8)&255, length&255);
    }
    static byte[][] reads() {
        byte[][] packets = new byte[SPECS.length*2][];
        for (int i=0; i<SPECS.length; i++) {
            packets[i*2] = request(SPECS[i][0], SPECS[i][1]);
            packets[i*2+1] = request(SPECS[i][0], SPECS[i][1]);
        }
        return packets;
    }
    static boolean safeRead(byte[] value) {
        for (int[] spec:SPECS)
            if (Arrays.equals(value, request(spec[0], spec[1]))) return true;
        return false;
    }
    private static boolean repeated(int address) {
        return Integer.valueOf(2).equals(counts.get(address));
    }
    static boolean maySend(byte[] value) {
        if (!safeRead(value)) return false;
        int a = address(value);
        if (a == ANCHOR_ADDRESS) return true;
        if (!repeated(ANCHOR_ADDRESS)) return false;
        if (a == LITERAL_ADDRESS) return true;
        if (!repeated(LITERAL_ADDRESS)) return false;
        if (a == POINTER_ADDRESS) return true;
        return repeated(POINTER_ADDRESS);
    }
    static void reset() {
        seen.clear();
        counts.clear();
    }
    static boolean accept(byte[] request, byte[] value) {
        if (!maySend(request) || value == null || value.length != length(request)) return false;
        int a = address(request);
        if (a == ANCHOR_ADDRESS) {
            StringBuilder hex = new StringBuilder();
            for (byte b:value) hex.append(String.format(Locale.ROOT, "%02x", b&255));
            if (!ANCHOR.equals(hex.toString())) return false;
        }
        if (a == LITERAL_ADDRESS && word(value, 12) != POINTER_ADDRESS) return false;
        if (a == POINTER_ADDRESS && word(value, 0) != 0x81b8a9) return false;
        byte[] prior = seen.get(a);
        if (prior != null) {
            if (!Arrays.equals(prior, value) || repeated(a)) return false;
            counts.put(a, 2);
        } else {
            seen.put(a, value.clone());
            counts.put(a, 1);
        }
        return true;
    }
    private static void require(boolean condition, String failure) {
        if (!condition) throw new AssertionError(failure);
    }
    private static byte[] anchor() {
        byte[] bytes = new byte[256];
        for (int i=0; i<bytes.length; i++)
            bytes[i] = (byte)Integer.parseInt(ANCHOR.substring(i*2, i*2+2), 16);
        return bytes;
    }
    public static void main(String[] args) {
        byte[][] packets = reads();
        require(packets.length == 28, "Fixed operation count");
        int mutations = 0;
        for (byte[] packet:packets) {
            require(Protocol.valid(packet) && safeRead(packet), "Invalid allowlisted packet");
            for (int i=0; i<packet.length; i++) {
                byte[] changed = packet.clone();
                changed[i] ^= 1;
                require(!safeRead(changed), "Expanded read range");
                mutations++;
            }
        }
        require(!safeRead(null) && !safeRead(new byte[0]), "Malformed packet");
        for (int[] rejected:new int[][]{{0x3f9d0,63},{0x3f9d0,65},{0x3f9ce,64},{0x20037d,0},{0x20037d,2},{0x20037c,1},{0x200484,3},{0x200484,5},{0x10014,3},{0x10014,5},{0x3f97a,63},{0x3f97a,65},{0x13c10,7},{0x13c10,9},{0xfcf6,63},{0xfcf6,65},{0x201580,7},{0x201580,9},{0x20157c,8},{0x201584,8},{0x132a8,15},{0x132a8,17},{0x13850,95},{0x13850,97},{0x13160,63},{0x13160,65},{0x13162,64},{0x1315e,64},{0x201584,4},{0x29c,64},{0x813afc,512},{0x200000,4},{0x201614,4},{0x2016ac,8},
                {0x81eb80,256},{0x820080,128},{0x81c260,64},{0x81bd00,256},
                {0x816154,256},{0x816254,256},{0x820100,64},{0x81e0a4,128},
                {0x81d934,128},{0x81ecd0,128},{0x816094,192},{0x815db0,256},{0x816404,128},
                {0x815a4c,256},{0x815b4c,256},{0x81f298,256},
                {0x81f398,256},{0x81d314,256},{0x81dd18,256},
                {0x81de18,256},{0x81d9bc,256},{0x81be00,256},
                {0x81dabc,256},{0x81f784,256},{0x82157c,256},{0x8216a8,256},
                {0x820b30,256},{0x81bbd4,64},{0x81c416,32},
                {0x81f884,256},{0x81f984,256},{0x821518,100},{0x82167c,44},
                {0x81f620,512},{0x81fa78,512},{0x8113dc,512},
                {0x813afc,256},{0x813afc,511},{0x813afc,513},{0x29c,63},{0x29c,65},
                {0x81c100,256},{0x81c000,256}})
            require(!safeRead(request(rejected[0],rejected[1])), "Non-allowlisted memory");
        require(!safeRead(Protocol.text("HELLO")), "Non-read command");

        byte[] literal = new byte[256];
        literal[12]=(byte)0xac; literal[13]=0x16; literal[14]=0x20;
        byte[] pointer = {(byte)0xa9,(byte)0xb8,(byte)0x81,0};
        byte[] stock = anchor();
        reset();
        for (int i=2; i<packets.length; i++)
            require(!maySend(packets[i]), "Missing stock-anchor gate");
        require(!accept(packets[2],literal), "Out-of-order reply");
        require(accept(packets[0],stock) && !maySend(packets[2]), "Anchor repeat gate");
        byte[] changed = stock.clone(); changed[7]^=1;
        require(!accept(packets[1],changed), "Changed stock anchor");
        require(accept(packets[1],stock) && maySend(packets[2]), "Stock anchor");
        require(!maySend(packets[4]), "Missing literal gate");
        changed=literal.clone(); changed[13]^=1;
        require(!accept(packets[2],changed), "Changed dispatcher literal");
        require(accept(packets[2],literal) && !maySend(packets[4]), "Literal repeat gate");
        require(accept(packets[3],literal) && maySend(packets[4]), "Dispatcher literal");
        require(!maySend(packets[6]), "Missing current-pointer gate");
        changed=pointer.clone(); changed[0]^=2;
        require(!accept(packets[4],changed), "Changed current dispatcher");
        require(accept(packets[4],pointer) && !maySend(packets[6]), "Pointer repeat gate");
        require(accept(packets[5],pointer) && maySend(packets[6]), "Current dispatcher");
        require(!accept(packets[5],pointer), "Unexpected third response");
        for (int i=6; i<packets.length; i+=2) {
            byte[] code=new byte[length(packets[i])];
            Arrays.fill(code,(byte)(i+17));
            require(maySend(packets[i]) && accept(packets[i],code), "Fixed code read");
            changed=code.clone(); changed[0]^=1;
            require(!accept(packets[i+1],changed), "Changed repeated code");
            require(accept(packets[i+1],code), "Repeated fixed code");
        }
        reset();
        require(!maySend(packets[6]), "State leaked across sessions");
        System.out.println("PASS: fourteen exact C0 ranges read twice, " + mutations
            + " packet mutations rejected; repeated stock/literal/current-pointer gates; no write commands");
    }
}
