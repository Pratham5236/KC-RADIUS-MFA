// Implement directly a  Radius client without using Netty and TinyRadius.
//  Netty and TinyRadius introduces classloading conflicts with Keycloak internals.
// Implement only PAP authentication (Access-Request → Access-Accept/Reject)

package com.cbuae.keycloak.radiusotp;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

class RadiusClient {

    private static final int ACCESS_REQUEST  = 1;
    private static final int ACCESS_ACCEPT   = 2;
    private static final int ACCESS_REJECT   = 3;
    private static final int ACCESS_CHALLENGE = 11;

    private static final int ATTR_USER_NAME      = 1;
    private static final int ATTR_USER_PASSWORD  = 2;
    private static final int ATTR_NAS_IDENTIFIER = 32;
    private static final int ATTR_REPLY_MESSAGE  = 18;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final RadiusOtpAuthenticator.RadiusRuntimeConfig config;

    RadiusClient(RadiusOtpAuthenticator.RadiusRuntimeConfig config) {
        this.config = config;
    }

    record Result(boolean accepted, String replyMessage) {}

    Result authenticate(String username, String otp) throws IOException {
        byte id = (byte) RANDOM.nextInt(256);
        byte[] authenticator = new byte[16];
        RANDOM.nextBytes(authenticator);

        byte[] secret = config.sharedSecret().getBytes(StandardCharsets.UTF_8);
        byte[] encryptedPassword = encryptPassword(otp, secret, authenticator);

        byte[] packet = buildAccessRequest(id, authenticator, username, encryptedPassword);
        byte[] response = sendAndReceive(packet);

        return parseResponse(response, id, secret, authenticator);
    }

    // RFC 2865: encrypt password in 16-byte chunks XORed with MD5(secret + authenticator)
    private byte[] encryptPassword(String password, byte[] secret, byte[] authenticator) {
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        // Pad to multiple of 16
        int paddedLen = ((passwordBytes.length + 15) / 16) * 16;
        if (paddedLen == 0) paddedLen = 16;
        byte[] padded = Arrays.copyOf(passwordBytes, paddedLen);

        byte[] encrypted = new byte[paddedLen];
        byte[] lastBlock = authenticator;

        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            for (int i = 0; i < paddedLen; i += 16) {
                md5.reset();
                md5.update(secret);
                md5.update(lastBlock);
                byte[] hash = md5.digest();
                for (int j = 0; j < 16; j++) {
                    encrypted[i + j] = (byte) (padded[i + j] ^ hash[j]);
                }
                lastBlock = Arrays.copyOfRange(encrypted, i, i + 16);
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 not available", e);
        }

        return encrypted;
    }

    private byte[] buildAccessRequest(byte id, byte[] authenticator,
                                      String username, byte[] encryptedPassword) {
        byte[] userNameBytes   = username.getBytes(StandardCharsets.UTF_8);
        byte[] nasIdBytes      = config.nasIdentifier() != null && !config.nasIdentifier().isBlank()
                                 ? config.nasIdentifier().getBytes(StandardCharsets.UTF_8)
                                 : null;

        // Calculate total length
        int length = 20; // header
        length += 2 + userNameBytes.length;         // User-Name attr
        length += 2 + encryptedPassword.length;     // User-Password attr
        if (nasIdBytes != null) {
            length += 2 + nasIdBytes.length;        // NAS-Identifier attr
        }

        byte[] packet = new byte[length];
        int pos = 0;

        // Header
        packet[pos++] = ACCESS_REQUEST;
        packet[pos++] = id;
        packet[pos++] = (byte) (length >> 8);
        packet[pos++] = (byte) (length & 0xFF);
        System.arraycopy(authenticator, 0, packet, pos, 16);
        pos += 16;

        // User-Name
        packet[pos++] = ATTR_USER_NAME;
        packet[pos++] = (byte) (2 + userNameBytes.length);
        System.arraycopy(userNameBytes, 0, packet, pos, userNameBytes.length);
        pos += userNameBytes.length;

        // User-Password
        packet[pos++] = ATTR_USER_PASSWORD;
        packet[pos++] = (byte) (2 + encryptedPassword.length);
        System.arraycopy(encryptedPassword, 0, packet, pos, encryptedPassword.length);
        pos += encryptedPassword.length;

        // NAS-Identifier (optional)
        if (nasIdBytes != null) {
            packet[pos++] = ATTR_NAS_IDENTIFIER;
            packet[pos++] = (byte) (2 + nasIdBytes.length);
            System.arraycopy(nasIdBytes, 0, packet, pos, nasIdBytes.length);
        }

        return packet;
    }

    private byte[] sendAndReceive(byte[] payload) throws IOException {
        InetAddress serverAddress = InetAddress.getByName(config.host());
        DatagramPacket outbound = new DatagramPacket(payload, payload.length, serverAddress, config.port());

        IOException lastException = null;
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(config.timeoutMs());

            for (int attempt = 0; attempt <= config.retries(); attempt++) {
                socket.send(outbound);

                byte[] buffer = new byte[4096];
                DatagramPacket inbound = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(inbound);
                    return Arrays.copyOf(inbound.getData(), inbound.getLength());
                } catch (SocketTimeoutException e) {
                    lastException = e;
                }
            }
        }

        throw lastException != null ? lastException : new IOException("RADIUS request failed");
    }

    private Result parseResponse(byte[] response, byte id, byte[] secret, byte[] requestAuthenticator)
            throws IOException {

        if (response.length < 20) {
            throw new IOException("RADIUS response too short");
        }
        if (response[1] != id) {
            throw new IOException("RADIUS response identifier mismatch");
        }

        // Verify response authenticator: MD5(code+id+length+requestAuth+attrs+secret)
        byte[] receivedAuth = Arrays.copyOfRange(response, 4, 20);
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            md5.update(response[0]);
            md5.update(response[1]);
            md5.update(response[2]);
            md5.update(response[3]);
            md5.update(requestAuthenticator);
            if (response.length > 20) {
                md5.update(response, 20, response.length - 20);
            }
            md5.update(secret);
            byte[] expectedAuth = md5.digest();
            if (!MessageDigest.isEqual(receivedAuth, expectedAuth)) {
                throw new IOException("RADIUS response authenticator verification failed");
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 not available", e);
        }

        String replyMessage = extractReplyMessage(response);
        int code = response[0] & 0xFF;

        return switch (code) {
            case ACCESS_ACCEPT   -> new Result(true,  replyMessage);
            case ACCESS_REJECT   -> new Result(false, replyMessage);
            case ACCESS_CHALLENGE -> new Result(false, "RADIUS challenge is not supported in OTP-only mode");
            default -> new Result(false, "Unexpected RADIUS response code: " + code);
        };
    }

    private String extractReplyMessage(byte[] packet) {
        int pos = 20;
        while (pos + 2 <= packet.length) {
            int type   = packet[pos] & 0xFF;
            int length = packet[pos + 1] & 0xFF;
            if (length < 2 || pos + length > packet.length) break;
            if (type == ATTR_REPLY_MESSAGE) {
                return new String(packet, pos + 2, length - 2, StandardCharsets.UTF_8);
            }
            pos += length;
        }
        return null;
    }
}