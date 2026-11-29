package com.ids.ids_controller.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import java.net.*;
import java.util.*;

/** Exact IPv4 peer allowlist, fail closed. Must be called by the TCP receiver before consuming any bytes. */
@Component
public class ProbeAccessPolicy {
    private final Set<String> allowed;
    public ProbeAccessPolicy(@Value("${ids.security.allowed-probes:}") String csv) {
        Set<String> entries = new HashSet<>();
        if (csv != null && !csv.isBlank()) for (String item : csv.split(",", -1)) {
            String ip = item.trim();
            if (!InputValidation.isIpv4(ip)) throw new IllegalArgumentException("Nieprawidłowy IPv4 w IDS_ALLOWED_PROBES");
            entries.add(ip);
        }
        allowed = Set.copyOf(entries);
    }
    public boolean allows(SocketAddress remote) {
        return remote instanceof InetSocketAddress peer && peer.getAddress() instanceof Inet4Address
                && allowed.contains(peer.getAddress().getHostAddress());
    }
}
