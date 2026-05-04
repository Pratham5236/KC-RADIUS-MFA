package com.cbuae.keycloak.radiusotp;

import io.netty.buffer.Unpooled;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import org.tinyradius.core.RadiusPacketException;
import org.tinyradius.core.attribute.AttributeTypes;
import org.tinyradius.core.attribute.type.RadiusAttribute;
import org.tinyradius.core.dictionary.DefaultDictionary;
import org.tinyradius.core.dictionary.Dictionary;
import org.tinyradius.core.packet.PacketType;
import org.tinyradius.core.packet.request.AccessRequest;
import org.tinyradius.core.packet.request.RadiusRequest;
import org.tinyradius.core.packet.response.RadiusResponse;

class RadiusClient {

    private static final Dictionary DICTIONARY = DefaultDictionary.INSTANCE;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final RadiusOtpAuthenticator.RadiusRuntimeConfig config;

    RadiusClient(RadiusOtpAuthenticator.RadiusRuntimeConfig config) {
        this.config = config;
    }

    Result authenticate(String username, String otp) throws IOException {
        RadiusRequest encodedRequest = buildRequest(username, otp);
        byte[] responseBytes = sendAndReceive(encodedRequest.toBytes());

        RadiusResponse response = decodeResponse(encodedRequest, responseBytes);
        String replyMessage = response.getAttribute(AttributeTypes.REPLY_MESSAGE)
            .map(RadiusAttribute::getValueString)
            .orElse(null);

        byte packetType = response.getType();
        if (packetType == PacketType.ACCESS_ACCEPT) {
            return new Result(true, replyMessage);
        }
        if (packetType == PacketType.ACCESS_REJECT) {
            return new Result(false, replyMessage);
        }
        if (packetType == PacketType.ACCESS_CHALLENGE) {
            return new Result(false, "RADIUS challenge is not supported in OTP-only mode");
        }

        return new Result(false, "Unexpected RADIUS response type: " + packetType);
    }

    record Result(boolean accepted, String replyMessage) {}

    private RadiusRequest buildRequest(String username, String otp) throws IOException {
        try {
            byte requestId = (byte) RANDOM.nextInt(256);
            RadiusRequest request = ((AccessRequest) RadiusRequest.create(
                DICTIONARY,
                PacketType.ACCESS_REQUEST,
                requestId,
                null,
                List.of()
            ))
                .withPapPassword(otp)
                .addAttribute("User-Name", username);

            if (config.nasIdentifier() != null && !config.nasIdentifier().isBlank()) {
                request = request.addAttribute("NAS-Identifier", config.nasIdentifier());
            }

            return request.encodeRequest(config.sharedSecret());
        } catch (RadiusPacketException e) {
            throw new IOException("Failed to build RADIUS request", e);
        }
    }

    private byte[] sendAndReceive(byte[] payload) throws IOException {
        InetAddress serverAddress = InetAddress.getByName(config.host());
        DatagramPacket outbound = new DatagramPacket(payload, payload.length, serverAddress, config.port());

        IOException lastException = null;
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(config.timeoutMs());

            for (int attempt = 0; attempt <= config.retries(); attempt++) {
                socket.send(outbound);

                byte[] responseBuffer = new byte[4096];
                DatagramPacket inbound = new DatagramPacket(responseBuffer, responseBuffer.length);
                try {
                    socket.receive(inbound);
                    return Arrays.copyOf(inbound.getData(), inbound.getLength());
                } catch (SocketTimeoutException e) {
                    lastException = e;
                }
            }
        }

        throw lastException == null ? new IOException("RADIUS request failed") : lastException;
    }

    private RadiusResponse decodeResponse(RadiusRequest request, byte[] responseBytes) throws IOException {
        try {
            RadiusResponse response = RadiusResponse.fromByteBuf(DICTIONARY, Unpooled.wrappedBuffer(responseBytes));

            if (response.getId() != request.getId()) {
                throw new IOException("RADIUS response identifier mismatch");
            }

            return response.decodeResponse(config.sharedSecret(), request.getAuthenticator());
        } catch (RadiusPacketException e) {
            throw new IOException("Failed to decode or verify RADIUS response", e);
        }
    }
}
