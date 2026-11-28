package com.ids.ids_controller.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import java.time.Instant;
import java.util.List;

public record Incident(
        String id,
        String sensorId,
        List<String> targetIps,
        List<String> sourceIps,
        Instant timestamp,
        Instant endTimestamp,
        String description,
        double maxProbability,
        byte[] pcapData,
        String idmefJson,
        boolean attributionIncomplete
) {
    public Incident {
        targetIps = List.copyOf(targetIps);
        sourceIps = List.copyOf(sourceIps);
    }
    public String getId() { return id; }
    public String getSensorId() { return sensorId; }
    public List<String> getTargetIps() { return targetIps; }
    public List<String> getSourceIps() { return sourceIps; }
    public String targetIp() { return targetIps.isEmpty() ? null : targetIps.getFirst(); }
    public String getTargetIp() { return targetIp(); }
    public boolean isOngoing() { return endTimestamp == null; }
    public boolean isAlertAvailable() { return idmefJson != null && !idmefJson.isBlank(); }
    public boolean isPcapAvailable() { return !isOngoing() && pcapData != null && pcapData.length > 24; }

    @JsonIgnore public byte[] pcapData() { return pcapData; }
    @JsonIgnore public String idmefJson() { return idmefJson; }

    public Incident withIdmefJson(String json) {
        return new Incident(id, sensorId, targetIps, sourceIps, timestamp, endTimestamp,
                description, maxProbability, pcapData, json, attributionIncomplete);
    }
}
