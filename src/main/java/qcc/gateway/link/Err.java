package qcc.gateway.link;

/** 协议错误码（1–10 沿用 QCC-SSL 1.0，11 起为流式绑定新增）。 */
public final class Err extends Exception {
    public static final int VERSION = 1, SUITE = 2, UNKNOWN_ID = 3, NOT_AUTHORISED = 4, BAD_MESSAGE = 5, BAD_FINISHED = 6,
            OVERLOADED = 11, TARGET_NOT_ALLOWED = 12, PERMISSION = 13, PROTOCOL = 14, LIMIT = 15, REVOKED = 16, TARGET_UNAVAILABLE = 17, RESUME_INVALID = 18,
            IO = 19, STOPPING = 20;
    private static final String[] NAMES = {"", "unsupportedVersion", "unsupportedSuite", "unknownIdentity", "identityNotAuthorised", "badMessage",
            "badFinished", "unknownSession", "sessionExpired", "replayOrOutOfOrder", "decryptFailed", "overloaded", "targetNotAllowed",
            "permissionDenied", "protocolError", "limitExceeded", "revoked", "targetUnavailable", "resumeInvalid", "ioError", "stopping"};
    public final int code;
    public final long retryAfterMs;
    public Err(int code, String msg) { this(code, msg, 0); }
    public Err(int code, String msg, long retryAfterMs) { super(msg, null, false, false); this.code = code; this.retryAfterMs = retryAfterMs; }
    public static String name(int c) { return c > 0 && c < NAMES.length ? NAMES[c] : "error" + c; }
}
