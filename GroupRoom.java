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
@SuppressWarnings("serial")
    private static class GroupRoom implements Serializable {
        private static final long serialVersionUID = 1L;
        final String groupId;
        final String name;
        final String creator;
        final Set<String> members = ConcurrentHashMap.newKeySet();
        final List<ChatMessage> messages = Collections.synchronizedList(new ArrayList<>());

        GroupRoom(String groupId, String name, String creator, Collection<String> initialMembers) {
            this.groupId = groupId;
            this.name = name;
            this.creator = creator;
            this.members.add(creator);
            if (initialMembers != null) {
                for (String m : initialMembers) {
                    if (m != null && !m.trim().isEmpty()) {
                        this.members.add(m.trim());
                    }
                }
            }
        }
    }
