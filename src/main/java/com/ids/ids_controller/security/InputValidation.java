package com.ids.ids_controller.security;

import com.ids.ids_controller.model.*;
import com.ids.ids_controller.service.BaselineService;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;

/** Validate every imported entry before changing any configuration. */
public final class InputValidation {
    public static final int MAX_IMPORT_BYTES = 1024 * 1024;
    private InputValidation() {}
    private static void require(boolean valid, String message) {
        if (!valid) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
    public static boolean isIpv4(String value) {
        if (value == null || !value.matches("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")) return false;
        for (String part : value.split("\\.")) if (Integer.parseInt(part) > 255) return false;
        return true;
    }
    public static void ipv4(String value) { require(isIpv4(value), "Nieprawidłowy adres IPv4"); }
    private static void optionalText(String value) {
        require(value == null || (value.length() <= 255 && value.codePoints().noneMatch(Character::isISOControl)), "Nieprawidłowe pole tekstowe (maks. 255 znaków, bez znaków sterujących)");
    }
    public static void sensor(SensorMetadata m) {
        require(m != null, "Brak metadanych sensora");
        optionalText(m.getName()); optionalText(m.getHostname()); optionalText(m.getModel()); optionalText(m.getLocation());
    }
    public static void target(TargetMetadata m) {
        require(m != null, "Brak metadanych celu");
        optionalText(m.getName()); optionalText(m.getHostname()); optionalText(m.getLocation());
    }
    private static boolean host(String h) {
        if (h == null || h.isBlank() || h.length() > 253) return false;
        if (h.matches("[0-9.]+")) return isIpv4(h);
        for (String part : h.split("\\.", -1)) if (!part.matches("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")) return false;
        return true;
    }
    public static void siemId(String id) { require(id != null && id.matches("[A-Za-z0-9_-]{1,128}"), "Nieprawidłowy identyfikator SIEM"); }
    public static void siem(SiemTargetMetadata m, boolean imported) {
        require(m != null, "Brak konfiguracji SIEM");
        optionalText(m.getName()); require(m.getName() != null && !m.getName().isBlank(), "Nazwa SIEM jest wymagana");
        require(host(m.getHost()), "Host SIEM musi być IPv4 lub nazwą DNS bez URL");
        require(m.getPort() >= 1 && m.getPort() <= 65535, "Port SIEM poza zakresem 1–65535");
        if (imported || (m.getId() != null && !m.getId().isBlank())) siemId(m.getId());
    }
    public static void configuration(FullAssetMetadata m) {
        require(m != null, "Brak konfiguracji");
        if (m.getSensors() != null) {
            require(m.getSensors().size() <= 2000, "Za dużo sensorów w imporcie");
            m.getSensors().forEach((k,v) -> { ipv4(k); sensor(v); });
        }
        if (m.getTargets() != null) {
            require(m.getTargets().size() <= 10000, "Za dużo celów w imporcie");
            m.getTargets().forEach((k,v) -> { ipv4(k); target(v); });
        }
        if (m.getSiemTargets() != null) {
            require(m.getSiemTargets().size() <= 128, "Za dużo odbiorców SIEM w imporcie");
            Set<String> ids = new HashSet<>();
            for (var v : m.getSiemTargets()) { siem(v, true); require(ids.add(v.getId()), "Powtórzony identyfikator SIEM"); }
        }
    }
    public static void profile(Map<String, BaselineService.ProfileEntry> entries) {
        require(entries != null && entries.size() <= 6000, "Nieprawidłowy rozmiar profilu");
        entries.forEach((key,v) -> {
            int sep = key == null ? -1 : key.lastIndexOf(':');
            require(sep > 0 && key.substring(0,sep).matches("[A-Za-z0-9_.:-]{1,128}")
                    && BaselineService.FEATURES.contains(key.substring(sep+1)), "Nieprawidłowy klucz profilu");
            require(v != null && v.count() >= 0 && v.count() <= 9007199254740991L
                    && Double.isFinite(v.mean()) && v.mean() >= 0 && v.mean() <= 1e15
                    && Double.isFinite(v.m2()) && v.m2() >= 0 && v.m2() <= 1e40
                    && (v.count() >= 2 || v.m2() == 0) && (v.count() != 0 || v.mean() == 0), "Nieprawidłowa statystyka profilu");
        });
    }
}
