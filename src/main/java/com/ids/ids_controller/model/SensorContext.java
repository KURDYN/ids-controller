package com.ids.ids_controller.model;

import com.ids.ids_controller.service.EndpointAttributionService;
import java.io.ByteArrayOutputStream;
import java.time.Instant;
import java.util.*;

public class SensorContext {
    private static final int MAX_ROLLING_SIZE = 2000;
    private static final int MAX_ATTACK_PACKETS = 5000;
    private final String sensorId;
    private final Object pcapLock = new Object();
    private byte[] pcapGlobalHeader;
    private final Deque<byte[]> rollingPacketBuffer = new ArrayDeque<>();
    private volatile boolean isAttackOngoing;
    private ByteArrayOutputStream activeIncidentStream;
    private int attackPacketCount;
    private boolean activePcapHasHeader;
    private String currentIncidentId;
    private Instant startTimestamp;
    private String description;
    private double currentMaxProb;
    private final Set<String> sources = new LinkedHashSet<>();
    private final Set<String> targets = new LinkedHashSet<>();
    private boolean attributionIncomplete;

    public record Update(Incident incident, boolean started) {}

    public SensorContext(String sensorId) { this.sensorId = sensorId; }

    public void setGlobalHeader(byte[] header) {
        synchronized (pcapLock) {
            if (pcapGlobalHeader == null) pcapGlobalHeader = header.clone();
        }
    }

    public void registerPacket(byte[] packetWithHeader) {
        synchronized (pcapLock) {
            if (isAttackOngoing) {
                appendAttackPacket(packetWithHeader);
            } else {
                rollingPacketBuffer.addLast(packetWithHeader);
                if (rollingPacketBuffer.size() > MAX_ROLLING_SIZE) rollingPacketBuffer.removeFirst();
            }
        }
    }

    private void appendAttackPacket(byte[] packet) {
        if (attackPacketCount >= MAX_ATTACK_PACKETS) return;
        activeIncidentStream.writeBytes(packet);
        attackPacketCount++;
    }

    public Update startAttackOrUpdate(double probability, String description,
                                      EndpointAttributionService.Result attribution) {
        synchronized (pcapLock) {
            boolean started = !isAttackOngoing;
            if (started) {
                currentIncidentId = UUID.randomUUID().toString();
                startTimestamp = Instant.now(); // czas pierwszej detekcji, nie końca ataku
                this.description = description;
                currentMaxProb = probability;
                sources.clear();
                targets.clear();
                attributionIncomplete = false;
                activeIncidentStream = new ByteArrayOutputStream();
                attackPacketCount = 0;
                activePcapHasHeader = pcapGlobalHeader != null;
                if (activePcapHasHeader) activeIncidentStream.writeBytes(pcapGlobalHeader);
                while (!rollingPacketBuffer.isEmpty()) appendAttackPacket(rollingPacketBuffer.removeFirst());
                isAttackOngoing = true;
            }
            currentMaxProb = Math.max(currentMaxProb, probability);
            attributionIncomplete |= attribution.incomplete();
            addEndpoints(sources, attribution.sourceIps());
            addEndpoints(targets, attribution.targetIps());
            return new Update(snapshot(null, null), started);
        }
    }

    private void addEndpoints(Set<String> destination, List<String> candidates) {
        for (String ip : candidates) {
            if (destination.contains(ip)) continue;
            if (destination.size() >= EndpointAttributionService.MAX_ENDPOINTS) {
                attributionIncomplete = true;
                continue;
            }
            destination.add(ip);
        }
    }

    private Incident snapshot(Instant end, byte[] pcap) {
        return new Incident(currentIncidentId, sensorId, List.copyOf(targets), List.copyOf(sources),
                startTimestamp, end, description, currentMaxProb, pcap, null, attributionIncomplete);
    }

    public Incident endAttack() {
        synchronized (pcapLock) {
            if (!isAttackOngoing) return null;
            byte[] pcap = activePcapHasHeader ? activeIncidentStream.toByteArray() : null;
            Incident completed = snapshot(Instant.now(), pcap);
            isAttackOngoing = false;
            activeIncidentStream = null;
            activePcapHasHeader = false;
            attackPacketCount = 0;
            currentMaxProb = 0;
            currentIncidentId = null;
            startTimestamp = null;
            description = null;
            sources.clear();
            targets.clear();
            attributionIncomplete = false;
            return completed;
        }
    }

    public boolean isAttackOngoing() { return isAttackOngoing; }
    public String getSensorId() { return sensorId; }
}
