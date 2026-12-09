package networks;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
public static class ChatMessage implements Serializable {
        private static final long serialVersionUID = 1L;
        public final long seq;
        public final String from;
        public final String to;
        public final String body;
        public final String protocol;
        public final long sentAtMs;

        public ChatMessage(long seq, String from, String to, String body, String protocol, long sentAtMs) {
            this.seq = seq;
            this.from = from;
            this.to = to;
            this.body = body;
            this.protocol = protocol;
            this.sentAtMs = sentAtMs;
        }

        public String toLineFrame() {
            return "MSG|" + seq + "|" + escapeField(from) + "|" + escapeField(to) + "|"
                    + escapeField(protocol) + "|" + sentAtMs + "|" + escapeField(body);
        }

        public String toJsonFrame() {
            return "{\"type\":\"MSG\""
                    + ",\"seq\":" + seq
                    + ",\"from\":\"" + escapeJson(from) + "\""
                    + ",\"to\":\"" + escapeJson(to) + "\""
                    + ",\"protocol\":\"" + escapeJson(protocol) + "\""
                    + ",\"sentAtMs\":" + sentAtMs
                    + ",\"body\":\"" + escapeJson(body) + "\"}";
        }

        public String formatForProtocol(String targetProto) {
            return "JSON_V1".equalsIgnoreCase(targetProto) ? toJsonFrame() : toLineFrame();
        }
    }
