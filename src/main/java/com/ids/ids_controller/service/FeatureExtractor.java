package com.ids.ids_controller.service;

import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.springframework.stereotype.Service;

import java.net.Inet4Address;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;


@Service
public class FeatureExtractor {

    private static final int PCAP_RECEIVER_PORT = 9000;
    private static final int ICMP_ECHO_REQUEST_TYPE = 8;

    // Limity dotyczą wyłącznie dodatkowych statystyk atrybucji.
    private static final int MAX_ENDPOINT_PAIRS = 4096;
    private static final int MAX_PAIR_PORT_ENTRIES = 65536;

    private final Map<String, SensorState> sensorStates =
            new ConcurrentHashMap<>();

    private static class SensorState {
        long frameCount = 0;
        long totalFrameBytes = 0;
        long synCount = 0;
        long icmpCount = 0;

        final Set<String> activeFlows = new HashSet<>();
        final Map<String, Set<String>> portVarietyMap = new HashMap<>();
        long windowStartNanos = System.nanoTime();

        final Map<EndpointPair, MutableEndpointStats> endpoints = new HashMap<>();
        int pairPortEntries;
        boolean attributionTruncated;
    }

    public record EndpointPair(String sourceIp, String targetIp) {}

    private static class MutableEndpointStats {
        long synCount, icmpCount, frameCount, totalBytes, uniqueFlows;
        final Set<String> destinationPorts = new HashSet<>();
    }

    public record EndpointStats(EndpointPair pair, long synCount, long icmpCount,
                                long frameCount, long totalBytes, long uniqueFlows,
                                Set<String> destinationPorts) {
        public EndpointStats {
            destinationPorts = Set.copyOf(destinationPorts);
        }
    }

    public record FeatureWindow(
            long synCount,
            long icmpCount,
            long frameCount,
            long totalFrameBytes,
            double averageFrameSizeBytes,
            double trafficVolumeBytesPerSecond,
            double durationSeconds,
            int uniqueFlowCount,
            int portDiversity,
            List<EndpointStats> endpoints,
            boolean attributionTruncated
    ) {
        public FeatureWindow {
            endpoints = List.copyOf(endpoints);
        }
        public static FeatureWindow empty() {
            return new FeatureWindow(0, 0, 0, 0, 0.0, 0.0, 0.0, 0, 0, List.of(), false);
        }
    }

    public void extract(Packet packet, String sensorId) {
        if (packet == null) {
            return;
        }

        if (sensorId == null || sensorId.isBlank()) {
            throw new IllegalArgumentException("sensorId nie może być pusty");
        }

        if (isTrafficToController(packet)) {
            return;
        }

        if (!packet.contains(IpV4Packet.class)) {
            return;
        }

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);

        Inet4Address srcAddress = ipPacket.getHeader().getSrcAddr();
        Inet4Address dstAddress = ipPacket.getHeader().getDstAddr();

        if (isInvalidSourceAddress(srcAddress)) {
            return;
        }

        String srcIp = srcAddress.getHostAddress();
        String dstIp = dstAddress.getHostAddress();

        int packetSize = packet.length();

        int protocolNumber = ipPacket.getHeader().getProtocol().value() & 0xFF;

        SensorState state = sensorStates.computeIfAbsent(sensorId, k -> new SensorState());

        synchronized (state) {
            state.frameCount++;
            state.totalFrameBytes += packetSize;

            // Statystyki atrybucji i cechy detekcji należą do tego samego okna.
            boolean validTarget = !isInvalidSourceAddress(dstAddress);
            MutableEndpointStats stats = validTarget
                    ? getEndpointStats(state, srcIp, dstIp) : null;
            if (!validTarget) state.attributionTruncated = true;
            if (stats != null) {
                stats.frameCount++;
                stats.totalBytes += packetSize;
            }

            String flowKey = buildFlowKey(packet, srcIp, dstIp, protocolNumber);
            boolean newFlow = state.activeFlows.add(flowKey);
            if (newFlow && validTarget) {
                // SYN+ACK i ICMP Echo Reply wskazują przeciwny kierunek inicjacji.
                // Dla pozostałych pakietów jest to kierunek pierwszej obserwacji.
                boolean reverse = false;
                if (packet.contains(TcpPacket.class)) {
                    var header = packet.get(TcpPacket.class).getHeader();
                    reverse = header.getSyn() && header.getAck();
                } else if (packet.contains(IcmpV4CommonPacket.class)) {
                    reverse = packet.get(IcmpV4CommonPacket.class).getHeader().getType().value() == 0;
                }
                MutableEndpointStats flowStats = reverse
                        ? getEndpointStats(state, dstIp, srcIp) : stats;
                if (flowStats != null) flowStats.uniqueFlows++;
            }

            if (packet.contains(TcpPacket.class)) {
                TcpPacket tcp = packet.get(TcpPacket.class);
                int dstPort = tcp.getHeader().getDstPort().valueAsInt();

                boolean syn = tcp.getHeader().getSyn();
                boolean ack = tcp.getHeader().getAck();

                if (syn && !ack) {
                    state.synCount++;
                    addDestinationPort(state, srcIp, "TCP", dstPort);
                    if (stats != null) {
                        stats.synCount++;
                        addPairPort(state, stats, "TCP:" + dstPort);
                    }
                }
            }

            if (packet.contains(UdpPacket.class)) {
                UdpPacket udp = packet.get(UdpPacket.class);
                int dstPort = udp.getHeader().getDstPort().valueAsInt();
                addDestinationPort(state, srcIp, "UDP", dstPort);
                if (stats != null) addPairPort(state, stats, "UDP:" + dstPort);
            }

            if (packet.contains(IcmpV4CommonPacket.class)) {
                IcmpV4CommonPacket icmp = packet.get(IcmpV4CommonPacket.class);
                if (icmp.getHeader().getType().value() == (byte) ICMP_ECHO_REQUEST_TYPE) {
                    state.icmpCount++;
                    if (stats != null) stats.icmpCount++;
                }
            }
        }
    }

    private boolean isInvalidSourceAddress(Inet4Address address) {

        return address.isLoopbackAddress()
                || address.isAnyLocalAddress()
                || address.isMulticastAddress()
                || address.getHostAddress().equals("255.255.255.255");
    }

    private boolean isTrafficToController(Packet packet) {

        if (!packet.contains(TcpPacket.class)) {
            return false;
        }

        TcpPacket tcp = packet.get(TcpPacket.class);

        int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
        int dstPort = tcp.getHeader().getDstPort().valueAsInt();
        return srcPort == PCAP_RECEIVER_PORT || dstPort == PCAP_RECEIVER_PORT;
    }

    // IDENTYFIKACJA PRZEPŁYWÓW
    private String buildFlowKey(Packet packet, String srcIp, String dstIp, int protocolNumber) {
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);

            int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();

            return buildBidirectionalFlowKey("TCP", srcIp + ":" + srcPort, dstIp + ":" + dstPort);
        }

        if (packet.contains(UdpPacket.class)) {
            UdpPacket udp = packet.get(UdpPacket.class);

            int srcPort = udp.getHeader().getSrcPort().valueAsInt();
            int dstPort = udp.getHeader().getDstPort().valueAsInt();

            return buildBidirectionalFlowKey("UDP", srcIp + ":" + srcPort, dstIp + ":" + dstPort);
        }

        if (packet.contains(IcmpV4CommonPacket.class)) {
            return buildBidirectionalFlowKey("ICMP", srcIp, dstIp);
        }

        return buildBidirectionalFlowKey("IP-" + protocolNumber, srcIp, dstIp);
    }

    private String buildBidirectionalFlowKey(String protocol, String endpointA, String endpointB) {
        if (endpointA.compareTo(endpointB) <= 0) {
            return protocol + "|" + endpointA + "|" + endpointB;
        }
        return protocol + "|" + endpointB + "|" + endpointA;
    }


    // PORT VARIETY
    private void addDestinationPort(SensorState state, String srcIp, String protocol, int dstPort) {
        String portIdentifier = protocol + ":" + dstPort;
        state.portVarietyMap.computeIfAbsent(srcIp, k -> new HashSet<>()).add(portIdentifier);
    }

    private MutableEndpointStats getEndpointStats(SensorState state, String srcIp, String dstIp) {
        EndpointPair pair = new EndpointPair(srcIp, dstIp);
        MutableEndpointStats stats = state.endpoints.get(pair);
        if (stats == null) {
            if (state.endpoints.size() >= MAX_ENDPOINT_PAIRS) {
                state.attributionTruncated = true;
                return null;
            }
            stats = new MutableEndpointStats();
            state.endpoints.put(pair, stats);
        }
        return stats;
    }

    private void addPairPort(SensorState state, MutableEndpointStats stats, String port) {
        if (stats.destinationPorts.contains(port)) return;
        if (state.pairPortEntries >= MAX_PAIR_PORT_ENTRIES) {
            state.attributionTruncated = true;
            return;
        }
        stats.destinationPorts.add(port);
        state.pairPortEntries++;
    }

    public FeatureWindow drainWindow(String sensorId) {
        SensorState state = sensorStates.get(sensorId);

        if (state == null) {
            // Rozpocznij pomiar również w segmencie bez pakietów.
            // Pierwsza migawka nie ma jeszcze wiarygodnego czasu trwania.
            sensorStates.computeIfAbsent(sensorId, k -> new SensorState());
            return FeatureWindow.empty();
        }

        synchronized (state) {
            long now = System.nanoTime();
            double elapsedSeconds = (now - state.windowStartNanos) / 1_000_000_000.0;

            if (elapsedSeconds <= 0.0 || !Double.isFinite(elapsedSeconds)) {
                elapsedSeconds = 0.000000001;
            }

            return drain(state, now, elapsedSeconds);
        }
    }

    // Osobna instancja ekstraktora w laboratorium: czas pochodzi z PCAP.
    public FeatureWindow drainFixedWindow(String sensorId, double durationSeconds) {
        if (!Double.isFinite(durationSeconds) || durationSeconds <= 0) {
            throw new IllegalArgumentException("Nieprawidłowy czas okna");
        }
        SensorState state = sensorStates.computeIfAbsent(sensorId, k -> new SensorState());
        synchronized (state) {
            return drain(state, System.nanoTime(), durationSeconds);
        }
    }

    private FeatureWindow drain(SensorState state, long now, double elapsedSeconds) {
        long frameCount = state.frameCount;
        long totalFrameBytes = state.totalFrameBytes;

        double averageFrameSize = frameCount == 0 ? 0.0 : (double) totalFrameBytes / frameCount;

        double trafficVolume = totalFrameBytes / elapsedSeconds;

        int uniqueFlowCount = state.activeFlows.size();

        int portDiversity = state.portVarietyMap.values().stream().mapToInt(Set::size).sum();

        List<EndpointStats> endpoints = new ArrayList<>(state.endpoints.size());
        state.endpoints.forEach((pair, stats) -> endpoints.add(new EndpointStats(
                pair, stats.synCount, stats.icmpCount, stats.frameCount,
                stats.totalBytes, stats.uniqueFlows, stats.destinationPorts)));

        FeatureWindow result = new FeatureWindow(
                state.synCount,
                state.icmpCount,
                frameCount,
                totalFrameBytes,
                averageFrameSize,
                trafficVolume,
                elapsedSeconds,
                uniqueFlowCount,
                portDiversity,
                endpoints,
                state.attributionTruncated
        );

        state.frameCount = 0;
        state.totalFrameBytes = 0;

        state.synCount = 0;
        state.icmpCount = 0;

        state.activeFlows.clear();
        state.portVarietyMap.clear();
        state.endpoints.clear();
        state.pairPortEntries = 0;
        state.attributionTruncated = false;

        state.windowStartNanos = now;

        return result;
    }
}
