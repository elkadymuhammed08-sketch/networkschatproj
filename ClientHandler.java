private static class ClientHandler extends Thread {
        private final Socket socket;
        private ClientSession session;

        ClientHandler(Socket socket) {
            super("ClientHandler-" + socket.getRemoteSocketAddress());
            this.socket = socket;
        }

        @Override
        public void run() {
            final String connId = "sock_" + connCounter.incrementAndGet();
            String initialUserId = deriveStableDeviceId(socket);
            try {
                BufferedReader in = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                OutputStream rawOut = socket.getOutputStream();
                PrintWriter out = new PrintWriter(
                        new OutputStreamWriter(rawOut, StandardCharsets.UTF_8), false);

                String firstLine = in.readLine();
                if (firstLine == null) return;

                if (isHttpRequestLine(firstLine)) {
                    handleHttp(firstLine, in, rawOut, socket);
                    return;
                }

                String protocol = "LINE_V1";
                String requestedUser = initialUserId;
                boolean hello = false;
                if (firstLine.startsWith("HELLO|")) {
                    String[] helloParts = firstLine.split("\\|", -1);
                    hello = true;
                    if (helloParts.length >= 2 && !helloParts[1].trim().isEmpty()) {
                        requestedUser = unescapeField(helloParts[1].trim());
                    }
                    if (helloParts.length >= 3) protocol = normalizeProtocol(helloParts[2].trim());
                } else if (firstLine.trim().startsWith("{")
                        && "HELLO".equalsIgnoreCase(extractJsonString(firstLine, "type"))) {
                    protocol = "JSON_V1";
                    hello = true;
                    String requested = extractJsonString(firstLine, "userId");
                    if (requested != null && !requested.trim().isEmpty()) requestedUser = requested.trim();
                }

                session = new ClientSession(connId, requestedUser, protocol, socket, out);
                session.lastActivityMs = System.currentTimeMillis();
                socketConnections.put(connId, session);

                session.sendFrame("JSON_V1".equals(protocol)
                        ? "{\"type\":\"CONNECTED\",\"userId\":\"" + escapeJson(requestedUser) + "\",\"protocol\":\"" + protocol + "\",\"authRequired\":true}"
                        : "CONNECTED|" + escapeField(requestedUser) + "|" + protocol);

                if (!hello) processIncomingSocketLine(firstLine, session);

                String line;
                while ((line = in.readLine()) != null && session.online) {
                    processIncomingSocketLine(line, session);
                }
            } catch (IOException e) {
                // Normal client disconnect.
            } finally {
                if (session != null) {
                    session.online = false;
                    socketConnections.remove(session.connId, session);
                    if (session.authenticated) {
                        sessions.remove(session.userId, session);
                    }
                    session.closeQuietly();
                } else {
                    try { socket.close(); } catch (IOException ignored) { }
                }
            }
        }
    }