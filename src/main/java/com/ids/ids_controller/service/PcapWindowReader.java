package com.ids.ids_controller.service;

import org.pcap4j.packet.EthernetPacket;
import java.io.*;
import java.nio.*;
import java.nio.file.*;
import java.security.*;
import java.util.HexFormat;

/** Classic PCAP (Ethernet), timestamps of records, not arrival time. */
public final class PcapWindowReader {
    private static final long MAX_SECONDS = 7L * 86400;
    private static final long MAX_RECORD = 16L * 1024 * 1024;
    private PcapWindowReader() {}
    @FunctionalInterface public interface Consumer {
        void accept(long epochSecond, FeatureExtractor.FeatureWindow window,
                    long capturedRecords, long truncatedRecords, long decodeErrors) throws IOException;
    }
    public record Summary(long startEpochSecond, long endEpochSecondExclusive, long windows,
                          String sha256, long decodeErrors, long truncatedRecords) {}
    public static Summary read(Path file, String sensor, Consumer consumer) throws IOException {
        final MessageDigest md;
        try { md = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        var extractor = new FeatureExtractor();
        try (var in = new DataInputStream(new BufferedInputStream(new DigestInputStream(Files.newInputStream(file), md)))) {
            byte[] global = in.readNBytes(24);
            if (global.length != 24) throw new IOException("Niepełny nagłówek PCAP");
            String magic = HexFormat.of().formatHex(global, 0, 4);
            ByteOrder order; long fractionLimit;
            switch (magic) {
                case "a1b2c3d4" -> { order = ByteOrder.BIG_ENDIAN; fractionLimit = 1_000_000; }
                case "d4c3b2a1" -> { order = ByteOrder.LITTLE_ENDIAN; fractionLimit = 1_000_000; }
                case "a1b23c4d" -> { order = ByteOrder.BIG_ENDIAN; fractionLimit = 1_000_000_000; }
                case "4d3cb2a1" -> { order = ByteOrder.LITTLE_ENDIAN; fractionLimit = 1_000_000_000; }
                default -> throw new IOException("Obsługiwany jest klasyczny PCAP, nie PCAPNG");
            }
            var g = ByteBuffer.wrap(global).order(order);
            if (g.getShort(4) != 2 || g.getShort(6) != 4 || g.getInt(20) != 1)
                throw new IOException("Wymagany PCAP 2.4 z linktype Ethernet (1)");
            long snaplen = Integer.toUnsignedLong(g.getInt(16));
            long first = -1, start = -1, window = -1, prevSec = -1, prevFrac = -1;
            long records = 0, truncated = 0, errors = 0, totalErrors = 0, totalTruncated = 0;
            while (true) {
                byte[] header = in.readNBytes(16);
                if (header.length == 0) break;
                if (header.length != 16) throw new IOException("Ucięty nagłówek rekordu");
                var h = ByteBuffer.wrap(header).order(order);
                long sec = Integer.toUnsignedLong(h.getInt()), frac = Integer.toUnsignedLong(h.getInt());
                long incl = Integer.toUnsignedLong(h.getInt()), orig = Integer.toUnsignedLong(h.getInt());
                if (frac >= fractionLimit || incl > snaplen || incl > MAX_RECORD || incl > orig)
                    throw new IOException("Nieprawidłowy rekord PCAP");
                if (sec < prevSec || (sec == prevSec && frac < prevFrac))
                    throw new IOException("PCAP nie jest posortowany chronologicznie; uporządkuj plik przed badaniem");
                prevSec = sec; prevFrac = frac;
                byte[] packet = in.readNBytes((int) incl);
                if (packet.length != incl) throw new IOException("Ucięty rekord PCAP");
                if (first < 0) {
                    first = sec;
                    // Początek w pełnej sekundzie, z wyjątkiem gdy pierwszy rekord leży dokładnie na granicy.
                    start = sec + (frac == 0 ? 0 : 1);
                    window = start;
                }
                if (sec - first > MAX_SECONDS) throw new IOException("Zakres PCAP przekracza 7 dni; podziel plik");
                if (sec < start) continue;
                while (window < sec) {
                    consumer.accept(window++, extractor.drainFixedWindow(sensor, 1.0), records, truncated, errors);
                    totalErrors += errors; totalTruncated += truncated;
                    records = truncated = errors = 0;
                }
                records++;
                if (incl < orig) truncated++;
                // Odtwarzamy identyczny parser Ethernet; błędy są widoczne w CSV.
                try { extractor.extract(EthernetPacket.newPacket(packet, 0, packet.length), sensor); }
                catch (Exception e) { errors++; }
            }
            // Ostatnia sekunda nie ma potwierdzonego końca przechwytywania: nie oceniamy jej.
            if (start < 0 || window <= start) throw new IOException("PCAP nie zawiera pełnych sekund do oceny");
            return new Summary(start, window, window - start, HexFormat.of().formatHex(md.digest()), totalErrors, totalTruncated);
        }
    }
}
