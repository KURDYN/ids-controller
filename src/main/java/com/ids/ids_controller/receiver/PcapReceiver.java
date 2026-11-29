package com.ids.ids_controller.receiver;

import com.ids.ids_controller.parser.PacketDecoder;
import com.ids.ids_controller.security.ProbeAccessPolicy;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.netty.Connection;
import reactor.netty.DisposableServer;
import reactor.netty.tcp.TcpServer;

import java.net.InetSocketAddress;
import java.net.SocketAddress;

@Component
public class PcapReceiver {

    private static final Logger log =
            LoggerFactory.getLogger(PcapReceiver.class);

    private final PacketDecoder packetDecoder;
    private final ProbeAccessPolicy probeAccessPolicy;

    private DisposableServer server;

    // Wstrzykiwanie zależności przez konstruktor
    public PcapReceiver(
            PacketDecoder packetDecoder,
            ProbeAccessPolicy probeAccessPolicy
    ) {
        this.packetDecoder = packetDecoder;
        this.probeAccessPolicy = probeAccessPolicy;
    }

    @PostConstruct
    public void startReceiving() {

        server = TcpServer.create()
                .host("0.0.0.0")
                .port(9000)
                .handle((in, out) -> {

                    Connection connection = (Connection) in;

                    SocketAddress remoteAddress =
                            connection.channel().remoteAddress();

                    // Weryfikacja adresu IP przed odbieraniem danych
                    if (!probeAccessPolicy.allows(remoteAddress)) {

                        log.warn(
                                "Odrzucono połączenie z niezaufanej sondy: {}",
                                remoteAddress
                        );

                        connection.dispose();

                        return Mono.empty();
                    }

                    // Polityka dostępu potwierdziła poprawny IPv4
                    InetSocketAddress peer =
                            (InetSocketAddress) remoteAddress;

                    String sensorId =
                            peer.getAddress().getHostAddress();

                    log.info(
                            "Zaufana sonda [{}] połączyła się z kontrolerem.",
                            sensorId
                    );

                    return in.receive()
                            .asByteArray()
                            .doOnNext(data -> {

                                log.debug(
                                        "Odebrano od sondy [{}]: {} bajtów",
                                        sensorId,
                                        data.length
                                );

                                packetDecoder.decode(data, sensorId);
                            })
                            .doOnError(error -> log.warn(
                                    "Błąd połączenia z sondą [{}]",
                                    sensorId,
                                    error
                            ))
                            .doFinally(signal -> log.info(
                                    "Zakończono połączenie z sondą [{}]: {}",
                                    sensorId,
                                    signal
                            ))
                            .then();
                })
                .bindNow();

        log.info(
                "Serwer PcapReceiver uruchomiony na porcie 9000"
        );
    }

    @PreDestroy
    public void stopReceiving() {

        if (server != null && !server.isDisposed()) {
            server.disposeNow();
            log.info("Serwer PcapReceiver został zatrzymany.");
        }
    }
}