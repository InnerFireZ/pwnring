package com.bako.ringlab;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.List;

/** Bundled reference bases and separately reviewed installable releases. */
public final class FirmwareCatalog {
    public interface Assets { InputStream open(String name)throws IOException; }
    public static final class Entry {
        public final String hardware,baseline,referenceAsset,referenceSha256;
        public final int referenceBytes;
        public final boolean offlineOnly;
        private Entry(String hardware,String baseline,String sha256,int bytes,boolean offlineOnly) {
            this.hardware=hardware;this.baseline=baseline;this.referenceSha256=sha256;
            this.referenceBytes=bytes;this.offlineOnly=offlineOnly;
            referenceAsset="firmware/reference/REFERENCE_ONLY_"+baseline+".bin";
        }
        public String status() {
            return offlineOnly?"Offline tests only; Android installation disabled. No PWNRing firmware candidate is available.":
                    "Original FW17 and PWNRing FW47 one-shot HID-exit release are bundled (FW46 kept for rollback).";
        }
        public boolean candidateAvailable(String sourceVersion) {
            return !offlineOnly&&FirmwareImage.reviewedReleaseFor(hardware,sourceVersion)!=null;
        }
        public FirmwareImage loadCandidate(Assets assets,String sourceVersion)throws IOException {
            FirmwareImage.Release release=offlineOnly?null:FirmwareImage.reviewedReleaseFor(hardware,sourceVersion);
            if(release==null)return null;
            FirmwareImage image=readImage(assets,"firmware/releases/"+release.targetVersion+".bin",0x24050);
            if(!release.sha256.equals(image.sha256)||!hardware.equals(image.hardware)||
                    !release.targetVersion.equals(image.version)||!image.isApprovedFor(hardware,sourceVersion))
                throw new IOException("Bundled candidate does not match its reviewed release");
            return image;
        }
        public boolean experimentalAvailable(String address,String sourceVersion) {
            return !offlineOnly&&FirmwareImage.experimentalFor(address,hardware,sourceVersion)!=null;
        }
        public boolean experimentalAvailable(String address,String sourceVersion,String targetVersion) {
            return !offlineOnly&&FirmwareImage.experimentalFor(address,hardware,sourceVersion,targetVersion)!=null;
        }
        public FirmwareImage loadExperimental(Assets assets,String address,String sourceVersion)throws IOException {
            return loadExperimental(assets,address,sourceVersion,null);
        }
        public FirmwareImage loadExperimental(Assets assets,String address,String sourceVersion,String targetVersion)throws IOException {
            FirmwareImage.Release trial=offlineOnly?null:FirmwareImage.experimentalFor(address,hardware,sourceVersion,targetVersion);
            if(trial==null)return null;
            FirmwareImage image=readImage(assets,trial.assetPath,0x24050);
            if(!image.isExperimentalFor(address,hardware,sourceVersion))
                throw new IOException("Experimental first-boot package does not match its exact authorization");
            return image;
        }
        public FirmwareImage loadReference(Assets assets)throws IOException {
            FirmwareImage image=readImage(assets,referenceAsset,referenceBytes);
            if(image.length()!=referenceBytes||!referenceSha256.equals(image.sha256)||
                    !hardware.equals(image.hardware)||!baseline.equals(image.version))
                throw new IOException("Bundled reference does not match its pinned hardware, version and SHA-256");
            return image;
        }
    }
    private static FirmwareImage readImage(Assets assets,String name,int limit)throws IOException {
        if(assets==null)throw new IllegalArgumentException("Missing firmware asset reader");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream(limit);
        try(InputStream input=assets.open(name)) {
            if(input==null)throw new IOException("Bundled firmware package is missing");
            byte[] buffer=new byte[4096];
            while(true) {
                int count=input.read(buffer,0,Math.min(buffer.length,limit-bytes.size()+1));
                if(count<0)break;
                if(count==0){int value=input.read();if(value<0)break;bytes.write(value);}
                else bytes.write(buffer,0,count);
                if(bytes.size()>limit)throw new IOException("Bundled firmware package exceeds its size limit");
            }
        }
        try { return FirmwareImage.parse(bytes.toByteArray()); }
        catch(IllegalArgumentException invalid){throw new IOException("Invalid bundled firmware package",invalid);}
    }
    private static final List<Entry> ENTRIES=Collections.singletonList(
            new Entry("RT11C_V1.0","RT11C_1.00.17_251215",
                    "2d0f480efde36a17bdd1896020fff2a4f2b3105da72077b1d0b9664a29aaf1c2",135708,false));
    private FirmwareCatalog(){}
    public static List<Entry> entries(){return ENTRIES;}
    public static Entry forHardware(String hardware) {
        for(Entry entry:ENTRIES)if(entry.hardware.equals(hardware))return entry;
        return null;
    }
}
