package com.bako.ringlab;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public final class FirmwareCatalogTest {
    private static final String A="12:34:56:78:9A:BC", B="12:34:56:78:9A:BD";
    static void check(boolean value){if(!value)throw new AssertionError();}
    interface Read {void run()throws IOException;}
    static void rejected(Read read)throws IOException {
        try{read.run();throw new AssertionError("Invalid asset accepted");}catch(IOException expected){}
    }
    public static void main(String[] args)throws Exception {
        Path assets=Paths.get(args.length==1?args[0]:"assets");
        FirmwareCatalog.Assets files=name->Files.newInputStream(assets.resolve(name));
        List<FirmwareCatalog.Entry> entries=FirmwareCatalog.entries();
        check(entries.size()==1);
        FirmwareCatalog.Entry entry=entries.get(0);
        check(entry==FirmwareCatalog.forHardware("RT11C_V1.0"));
        check(FirmwareCatalog.forHardware(null)==null&&FirmwareCatalog.forHardware("RT11CR_V1.0")==null);
        FirmwareImage stock=entry.loadReference(files);
        check(stock.version.equals("RT11C_1.00.17_251215")&&stock.sha256.equals("2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2"));
        for(String source:new String[]{"RT11C_1.00.12_250610","RT11C_1.04.25_261130","RT11C_1.04.27_261130","RT11C_1.04.28_261130","RT11C_1.04.29_261130","RT11C_1.04.30_261201","RT11C_1.04.31_261201","RT11C_1.04.41_261201","RT11C_1.04.42_261201","RT11C_1.04.44_261205"}) {
            check(entry.candidateAvailable(source));
            FirmwareImage release=entry.loadCandidate(files,source);
            check(release.version.equals("RT11C_1.04.46_261206")&&release.sha256.equals("f46fa1b09e9497b14da90d8f8d9707a43ac75e54c1690e1ce3c5092966624ac4"));
            check(release.isApprovedFor(A,entry.hardware,source)&&release.isApprovedFor(B,entry.hardware,source));
            check(!release.isApprovedFor(null,entry.hardware,source)&&!release.isApprovedFor(A+" ",entry.hardware,source));
        }
        // The new-ring hop: stock FW17 flashes straight to the last-working FW47.
        check(entry.candidateAvailable("RT11C_1.00.17_251215"));
        FirmwareImage newRing=entry.loadCandidate(files,"RT11C_1.00.17_251215");
        check(newRing.version.equals("RT11C_1.04.47_261206")&&newRing.sha256.equals("746248cb05b57aa5518d7572f61835d614834c393072e2985bcf20e2463a0b71"));
        check(newRing.isApprovedFor(A,entry.hardware,"RT11C_1.00.17_251215")&&newRing.isApprovedFor(B,entry.hardware,"RT11C_1.00.17_251215"));
        check(!newRing.isApprovedFor(null,entry.hardware,"RT11C_1.00.17_251215"));

        for(String source:new String[]{"RT11C_1.00.12_250610","RT11C_1.00.17_251215","RT11C_1.04.25_261130","RT11C_1.04.29_261130","RT11C_1.04.30_261201","RT11C_1.04.31_261201"})
            check(!entry.experimentalAvailable(A,source,"RT11C_1.04.41_261201"));
        check(!entry.experimentalAvailable(B,"RT11C_1.04.31_261201","RT11C_1.04.41_261201"));
        check(!entry.experimentalAvailable("30:31:47:33:13:04 ","RT11C_1.04.31_261201","RT11C_1.04.41_261201"));
        check(!entry.experimentalAvailable(A,"RT11CR_1.00.09_260424","RT11C_1.04.41_261201"));

        check(entry.experimentalAvailable(A,"RT11C_1.04.41_261201","RT11C_1.00.17_251215"));
        FirmwareImage rollback=entry.loadExperimental(files,A,"RT11C_1.04.41_261201","RT11C_1.00.17_251215");
        check(rollback.version.equals("RT11C_1.00.17_251215")&&rollback.sha256.equals(stock.sha256));
        check(rollback.isExperimentalFor(A,entry.hardware,"RT11C_1.04.41_261201")&&rollback.isExperimentalFor(B,entry.hardware,"RT11C_1.04.41_261201"));
        check(FirmwareImage.experimentalFor(A,entry.hardware,"RT11C_1.04.41_261201").destinationAddress.equals(A));
        FirmwareImage oneShot=entry.loadCandidate(files,"RT11C_1.04.46_261206");
        check(oneShot.version.equals("RT11C_1.04.47_261206")&&oneShot.sha256.equals("746248cb05b57aa5518d7572f61835d614834c393072e2985bcf20e2463a0b71"));
        check(oneShot.isApprovedFor(A,entry.hardware,"RT11C_1.04.46_261206")&&oneShot.isApprovedFor(B,entry.hardware,"RT11C_1.04.46_261206"));
        FirmwareImage displayFix=entry.loadCandidate(files,"RT11C_1.04.47_261206");
        check(displayFix.version.equals("RT11C_1.04.48_261208")&&displayFix.sha256.equals("a05e1c877f267d561ec5e818367c04d5d12f25041cbaa64a21e0716b0bc87ed2"));
        check(displayFix.isApprovedFor(A,entry.hardware,"RT11C_1.04.47_261206")&&displayFix.isApprovedFor(B,entry.hardware,"RT11C_1.04.47_261206"));
        check(entry.experimentalAvailable(A,"RT11C_1.04.47_261206","RT11C_1.00.17_251215"));
        check(entry.candidateAvailable("RT11C_1.04.47_261206"));

        for(String source:new String[]{"RT11C_1.00.12_250610","RT11C_1.04.25_261130","RT11C_1.04.29_261130","RT11C_1.04.30_261201","RT11C_1.04.31_261201","RT11C_1.04.41_261201","RT11C_1.04.42_261201","RT11C_1.04.44_261205","RT11C_1.04.45_261205"})
            check(entry.experimentalAvailable(A,source,"RT11C_1.00.17_251215"));
        check(!entry.experimentalAvailable(A,"RT11C_1.00.17_251215","RT11C_1.00.17_251215"));
        check(entry.candidateAvailable(entry.baseline)&&entry.loadCandidate(files,entry.baseline).version.equals("RT11C_1.04.47_261206"));

        byte[] exact=stock.bytes(),corrupt=exact.clone();corrupt[corrupt.length-1]^=1;
        rejected(()->entry.loadReference(name->new ByteArrayInputStream(corrupt)));
        rejected(()->entry.loadReference(name->new ByteArrayInputStream(Arrays.copyOf(exact,exact.length-1))));
        try{entries.clear();throw new AssertionError("Mutable catalog");}catch(UnsupportedOperationException expected){}
        System.out.println("FirmwareCatalog PASS: universal FW47 one-shot release with FW46 rollback and dynamic-address stock rollback retained");
    }
}
