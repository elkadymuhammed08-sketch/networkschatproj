private static class WebClientInfo {
        final String sid;
        final String ip;
        volatile String userId;
        volatile long lastSeenMs;

        WebClientInfo(String sid, String ip, String userId, long lastSeenMs) {
            this.sid = sid;
            this.ip = ip;
            this.userId = userId;
            this.lastSeenMs = lastSeenMs;
        }
    }
