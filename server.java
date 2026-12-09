public static final int PORT = 12345;
    private static final long ACTIVE_WINDOW_MS = 10_000L;
    private static final long WEB_SESSION_IDLE_TIMEOUT_MS = TimeUnit.HOURS.toMillis(12);

    private static final Path DATA_DIR = Paths.get("csen503_data");
    private static final Path USERS_FILE = DATA_DIR.resolve("users.txt");
    private static final Path STATE_FILE = DATA_DIR.resolve("state.ser");

    // --- Telemetry & Sequence Counters ---
    private static final AtomicLong totalMessages = new AtomicLong(0);
    private static final AtomicLong totalBytes = new AtomicLong(0);
    private static final AtomicLong totalLatencyMs = new AtomicLong(0);
    private static final AtomicLong latencySamples = new AtomicLong(0);
    private static final AtomicLong seqCounter = new AtomicLong(0);
    private static final AtomicLong gidCounter = new AtomicLong(0);
    private static final AtomicLong sidCounter = new AtomicLong(0);
    private static final AtomicLong connCounter = new AtomicLong(0);
    private static final long startTimeMs = System.currentTimeMillis();

    private static final SecureRandom RNG = new SecureRandom();

    // --- Authentication & Session State ---
    private static final ConcurrentHashMap<String, UserAccount> registeredUsers = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> webSessions = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Long> webSessionLastSeen = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, WebClientInfo> activeWebClients = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ClientSession> socketConnections = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ClientSession> sessions = new ConcurrentHashMap<>();
    private static final Set<String> knownUsers = ConcurrentHashMap.newKeySet();

    // --- Messaging Logs, Offline Queues & Groups ---
    private static final ConcurrentHashMap<String, List<ChatMessage>> userLogs = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ConcurrentLinkedQueue<ChatMessage>> offlineQueues = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, GroupRoom> groups = new ConcurrentHashMap<>();
    private static final List<ChatMessage> groupMessages = Collections.synchronizedList(new ArrayList<>());

    public static void main(String[] args) {
        System.out.println("[SERVER] Starting CSEN 503 Messaging Server on port " + PORT + "...");
        loadPersistedData();

        Thread consoleThread = new Thread(() -> {
            try (Scanner scanner = new Scanner(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
                while (scanner.hasNextLine()) {
                    String line = scanner.nextLine();
                    if (!line.trim().isEmpty()) {
                        routeMessage("server", "ALL", line, "LINE_V1", System.currentTimeMillis());
                        System.out.println("[CONSOLE] Sent broadcast: " + line);
                    }
                }
            }
        }, "Console-Thread");
        consoleThread.setDaemon(true);
        consoleThread.start();

        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            serverSocket.setReuseAddress(true);
            while (true) {
                Socket clientSocket = serverSocket.accept();
                clientSocket.setTcpNoDelay(true);
                clientSocket.setKeepAlive(true);
                new ClientHandler(clientSocket).start();
            }
        } catch (IOException e) {
            System.err.println("[SERVER] Fatal socket error: " + e.getMessage());
        }
    }
