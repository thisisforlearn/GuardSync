package com.guardsync.syncthing

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.NoRouteToHostException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.net.URL
import java.net.UnknownHostException
import java.net.UnknownServiceException
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

/*
 * SyncthingApi — a minimal, local-only Syncthing REST API client.
 *
 * WHAT THIS IS
 * ------------
 * A thin, dependency-free client for the Syncthing REST API served on the
 * *local* GUI/REST port (default https://127.0.0.1:8384). It talks ONLY to a
 * loopback address on this same device. It exists so GuardSync can *use*
 * Syncthing as one optional transport; see "NOT RELYING ONLY ON SYNCTHING".
 *
 * API VERIFIED AGAINST SYNCTHING UPSTREAM (docs.syncthing.net + syncthing/syncthing
 * source, REST docs "Written for v2.1.0"; the granular `/rest/config/...` endpoints exist
 * since v1.12.0, `untrusted` devices + `receiveencrypted` + `encryptionPassword`
 * since v1.9.0). Syncthing's REST API "is subject to change"; this client reads
 * back what it wrote instead of assuming success. Exact version compatibility
 * was NOT exercised against a live instance from here — call [isAvailable] and
 * handle every non-Success result.
 *
 * ENDPOINTS USED (all require the API key; only loopback is contacted)
 * -------------------------------------------------------------------
 *   GET    /rest/noauth/health                 (no auth; availability check; v2)
 *   GET    /rest/system/ping                   (auth; availability fallback; {"ping":"pong"})
 *   GET    /rest/system/status                 (system status; myID, uptime, ...)
 *   GET    /rest/system/version                (version string)
 *   GET    /rest/config                        (entire configuration; v1.12+, falls back to /rest/system/config)
 *   GET    /rest/config/folders[/id]           (folders)
 *   GET    /rest/config/devices[/id]           (devices)
 *   POST   /rest/config/devices                (add device; NOT a silent overwrite, see addDevice)
 *   POST   /rest/config/folders                (add folder; NOT a silent overwrite, see addFolder)
 *   PUT    /rest/config/folders/:id            (replace one folder; used by setEncryptionPassword)
 *   GET    /rest/config/restart-required       ({"requiresRestart":bool}; v1.12+)
 *
 * AUTHENTICATION (LOCALHOST API KEY)
 * ----------------------------------
 * Syncthing requires an API key once `configuration/gui/apikey` is set. The key
 * is sent ONLY in the `X-API-Key` request header (Syncthing also accepts
 * `Authorization: Bearer`, which we do not use). The key is NEVER placed in a
 * URL/query string, NEVER logged, NEVER written, NEVER returned, and NEVER
 * sent anywhere except the loopback Syncthing instance. No secret is embedded
 * in this source. HTTP redirects are disabled so a `Location` can never re-send
 * the key to another host. [fromSyncthingConfigDir] can read the key from
 * Syncthing's own local `config.xml` (read-only); supply it yourself otherwise.
 *
 * TLS
 * ---
 * TLS is ON by default (`https`). Syncthing generates a self-signed cert at
 * `<configDir>/https-cert.pem` (+ `https-key.pem`) when `gui.tls=true`. A
 * self-signed cert is NOT in any system trust store, so you must PIN it:
 * pass [trustedCertificatePem] (PEM text), or use [fromSyncthingConfigDir]
 * which loads `https-cert.pem`. With a pinned cert we trust ONLY that
 * certificate and verify the peer presents exactly it; hostname checking is
 * then satisfied by construction because the endpoint is literal loopback and
 * the cert is pinned (Syncthing's generated GUI cert commonly has no
 * 127.0.0.1/localhost SAN). Without a pin, the platform default trust manager
 * and hostname verifier apply. There is NO "trust all certificates" mode.
 * TLS still matters on loopback: other apps on the same device could otherwise
 * sniff `X-API-Key` and payloads. NOTE Syncthing itself defaults `gui.tls` to
 * false; [fromSyncthingConfigDir] honors the actual setting, the plain
 * constructor/[localhost] default to secure TLS=true.
 *
 * NOTHING SECRET TO COMMUNITY SERVERS
 * -----------------------------------
 * This client only ever connects to literal loopback (`localhost`, `127.0.0.1`
 * / any `127.0.0.0/8`, or `::1`); any other host is rejected with
 * [SyncthingResult.InvalidInput] before a socket is opened. It sends no
 * telemetry, contacts no discovery/relay/upgrade/community server, and adds no
 * hook that would. The API key, [setEncryptionPassword] value, and everything
 * in [getConfig] stay between this app and the local Syncthing process; nothing
 * is forwarded. (Syncthing *itself*, separately, may sync to peers/relays;
 * that is Syncthing's behavior, not this client, and folder `encryptionPassword`
 * + folder ID protect untrusted-peer/relay confidentiality — see below.)
 * Android note: app `usesCleartextTraffic=false` also blocks http; we use TLS.
 *
 * NO LOGS
 * -------
 * This file performs no logging whatsoever: no `android.util.Log`, no
 * `println`, no `System.out/err`, no `Timber`, no crash reporting, no
 * `java.util.logging`. Secrets and request/response bodies are never echoed
 * into messages; [SyncthingResult.Failed.message] carries only a short
 * server-provided error string (or a generic one), capped in length. `apiKey`
 * has no public accessor, and this class is not a `data class`, so `toString`
 * cannot leak it. `raw` JSON passed through from Syncthing may itself contain
 * `gui.apikey`, `gui.password`, `ldap`, and folder `encryptionPassword`; we
 * return it unmodified for honesty but never log it, and [SyncthingConfig.redacted]
 * offers a scrubbed copy for display. Callers must keep secrets out of their
 * own logs.
 *
 * ENCRYPTION PASSWORD ("encryptionPassword")
 * ------------------------------------------
 * Syncthing's *untrusted device* feature: a folder shared with a device may
 * carry a per-share secret, JSON key `encryptionPassword`, inside
 * `folder.devices[]` (NOT a top-level folder field; verified in Syncthing
 * `FolderDeviceConfiguration`). Data sent to that device is then encrypted with
 * XChaCha20-Poly1305/AES-SIV using a key derived (scrypt) from **password +
 * folder ID**; the untrusted peer needs the SAME password + folder ID to read
 * it, and must use folder type `receiveencrypted`. The password is a secret:
 * passed in memory, sent only to loopback Syncthing, never logged/embedded.
 * Keep password AND folder ID safe. NOTE Syncthing *silently unshares* a folder
 * from an `untrusted` device if no `encryptionPassword` is set (and folder is
 * not `receiveencrypted`); [setEncryptionPassword] re-reads state and reports
 * [SyncthingResult.Failed] rather than claiming success. Syncthing itself does
 * not call `encryptionPassword` folder-level; there is no `folder.encryptionPassword`.
 *
 * NOT RELYING ONLY ON SYNCTHING
 * -----------------------------
 * Syncthing is OPTIONAL here and must not be the sole trust/sync layer.
 * Every call returns [SyncthingResult]; Syncthing-not-running / TLS-misconfig /
 * wrong-key / timeout map to [SyncthingResult.Unavailable] or
 * [SyncthingResult.Failed] — never an exception, never a fake success. Check
 * [isAvailable]. Callers MUST degrade gracefully (GuardSync has its own
 * layer — see `MainActivity`: own AES-256 + signed pairing, Rust `guardsync`
 * core is separate; nothing here claims that core is wired). Secrets protected
 * ONLY by Syncthing transport/folder encryption are not protected when
 * Syncthing is absent; GuardSync's own encryption must not depend on this
 * client succeeding. Unknown response fields are passed through; unknown
 * request fields should not be assumed.
 *
 * NO OVERWRITING
 * --------------
 * This client never deletes, replaces, or silently upserts. [addDevice] and
 * [addFolder] FIRST check and return [SyncthingResult.AlreadyExists] instead of
 * overwriting an existing device/folder (Syncthing's POST would otherwise
 * *replace* it!). [setEncryptionPassword] changes exactly one field
 * (`encryptionPassword` on one `folder.devices[]` entry) and preserves all
 * other returned fields verbatim. (Only this file is new; nothing else in the
 * project is modified.)
 *
 * THREADING
 * ---------
 * All calls are BLOCKING. Call from a background thread, never the Android
 * main thread. Not a singleton; hold one instance. No shared mutable state;
 * safe to call concurrently, but concurrent config writes race server-side.
 *
 * SOURCE/LEGAL
 * ------------
 * Clean-room from public docs; no Syncthing source copied; talks to Syncthing
 * only over its public local REST API. No secrets in source.
 */

// ---------------------------------------------------------------------------
// Result type
// ---------------------------------------------------------------------------

/** Outcome of a [SyncthingApi] call. Syncthing being absent is a normal result, not a crash. */
sealed interface SyncthingResult<out T> {

    /** Request succeeded. [value] is parsed/returned data (never null). */
    data class Success<T>(val value: T) : SyncthingResult<T>

    /**
     * Syncthing is not reachable / not running / TLS or network misconfigured /
     * timed out. The app MUST work without Syncthing; treat sync as unavailable.
     * [message] is diagnostic; contains no secrets.
     */
    data class Unavailable(val message: String) : SyncthingResult<Nothing>

    /**
     * Syncthing WAS reached but the request failed. [httpStatus] is null when
     * failure was not an HTTP status (e.g. malformed response, verification
     * mismatch). [message] is short, sanitized, secret-free.
     */
    data class Failed(val httpStatus: Int?, val message: String) : SyncthingResult<Nothing>

    /** Input rejected locally BEFORE any network call (bad id, empty value, non-loopback, ...). */
    data class InvalidInput(val message: String) : SyncthingResult<Nothing>

    /** Target already exists; NOT overwritten. */
    data class AlreadyExists(val message: String) : SyncthingResult<Nothing>

    /** Target not found (e.g. no such folder/device/share). */
    data class NotFound(val message: String) : SyncthingResult<Nothing>
}

// ---------------------------------------------------------------------------
// Public data types (unknown fields are preserved in `raw`; nothing assumed)
// ---------------------------------------------------------------------------

/** Syncthing folder type. Verified strings. */
enum class FolderType(val wire: String) {
    SEND_RECEIVE("sendreceive"),
    SEND_ONLY("sendonly"),
    RECEIVE_ONLY("receiveonly"),

    /** Untrusted-device side: receive only encrypted blobs; cannot decrypt. */
    RECEIVE_ENCRYPTED("receiveencrypted"),
}

/** Syncthing device protocol compression. */
enum class Compression(val wire: String) {
    METADATA("metadata"),
    ALWAYS("always"),
    NEVER("never"),
}

/** `GET /rest/system/status`. [raw] is the full original JSON; unknown fields preserved. */
class SystemStatus(
    /** Local device ID (`myID`). Not a secret, but treat as identifying; not logged by this client. */
    val myID: String,
    /** Seconds since Syncthing started. */
    val uptimeSeconds: Long,
    /** `startTime` RFC3339 string as returned, or null. */
    val startTime: String?,
    /** Full original JSON object. */
    val raw: org.json.JSONObject,
)

/** `GET /rest/system/version`. [raw] full original; [version] short string or null. */
class SystemVersion(
    val version: String?,
    val raw: org.json.JSONObject,
)

/** `GET /rest/config`. Wrapper preserving everything; nothing is dropped. */
class SyncthingConfig(
    /** Full original configuration JSON, UNMODIFIED. NOTE may contain secrets; never logged here. */
    val raw: org.json.JSONObject,
) {
    /** Config format version, or -1 if absent. */
    val version: Int get() = raw.optInt("version", -1)

    /** All folders as returned. */
    fun folders(): List<org.json.JSONObject> = SyncthingApi.jsonArrayObjects(raw.optJSONArray("folders"))

    /** All devices as returned. */
    fun devices(): List<org.json.JSONObject> = SyncthingApi.jsonArrayObjects(raw.optJSONArray("devices"))

    /**
     * A deep copy with secrets scrubbed: `gui.apikey`, `gui.password`, `gui.user`?,
     * `ldap`, and every folder-device `encryptionPassword` are redacted. For
     * safe display. (`gui.user` is not secret but is redacted conservatively.)
     */
    fun redacted(): org.json.JSONObject = SyncthingApi.redactSecrets(raw)

    override fun toString(): String = redacted().toString()
}

/** A single added/updated device returned by Syncthing, unmodified; secrets-free scrubbed [redacted]. */
class DeviceEntry(val raw: org.json.JSONObject) {
    val deviceID: String get() = raw.optString("deviceID", "")
    val name: String get() = raw.optString("name", "")
    val untrusted: Boolean get() = raw.optBoolean("untrusted", false)
    fun redacted(): org.json.JSONObject = SyncthingApi.redactSecrets(raw)
    override fun toString(): String = redacted().toString()
}

/** A single added/updated folder returned by Syncthing, unmodified. */
class FolderEntry(val raw: org.json.JSONObject) {
    val id: String get() = raw.optString("id", "")
    val label: String get() = raw.optString("label", "")
    val path: String get() = raw.optString("path", "")
    val type: String get() = raw.optString("type", "")
    fun devices(): List<org.json.JSONObject> = SyncthingApi.jsonArrayObjects(raw.optJSONArray("devices"))
    fun redacted(): org.json.JSONObject = SyncthingApi.redactSecrets(raw)
    override fun toString(): String = redacted().toString()
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

class SyncthingApi(
    apiKey: String,
    host: String = DEFAULT_HOST,
    port: Int = DEFAULT_PORT,
    /** TLS (https). Default TRUE. See class doc; tls=false needs a non-TLS Syncthing + cleartext allowed. */
    val tls: Boolean = true,
    /**
     * PEM text of Syncthing's generated `https-cert.pem` to PIN (trust ONLY this
     * cert). Strongly recommended when [tls] and Syncthing uses a self-signed
     * cert. Never logged. Ignored when tls=false.
     */
    trustedCertificatePem: String? = null,
    /** Connect timeout ms. */
    val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    /** Read timeout ms. */
    val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
) {

    /** Secret. Never exposed, logged, or sent off-loopback. */
    private val apiKey: String = apiKey.also {
        require(it.isNotBlank()) { "apiKey must not be blank (local Syncthing X-API-Key)" }
    }

    /** Literal loopback host only; no DNS name that could resolve elsewhere. */
    private val host: String = host.also { requireLoopback(it) }

    init {
        require(port in 1..65535) { "port out of range" }
    }

    private val baseUrl: String =
        (if (tls) "https" else "http") + "://" + urlHost(this.host) + ":" + port

    /** Built once; trusts ONLY the pinned cert. Null = platform default TLS. */
    private val pinnedSslSocketFactory: SSLSocketFactory? = buildPinnedFactory(trustedCertificatePem, tls)
    private val pinnedCertificate: Certificate? = trustedCertificatePem?.takeIf { tls }?.let { parsePemCertificate(it) }

    /** Pinned-cert hostname verifier (endpoint is literal loopback; exact cert pinned). */
    private val pinnedHostnameVerifier: HostnameVerifier? =
        if (pinnedSslSocketFactory != null) {
            HostnameVerifier { _, session ->
                try {
                    session.peerCertificates.firstOrNull() == pinnedCertificate
                } catch (e: javax.net.ssl.SSLPeerUnverifiedException) {
                    false
                }
            }
        } else {
            null
        }

    // ---- availability -----------------------------------------------------

    /**
     * True iff a local Syncthing answered. Tries unauthenticated
     * `GET /rest/noauth/health`; only if that endpoint answered but did not succeed
     * (e.g. 404 on older Syncthing) does it fall back to authenticated
     * `GET /rest/system/ping`. A connect/timeout/TLS failure returns false at once
     * instead of burning a second timeout. Never throws.
     */
    fun isAvailable(): Boolean {
        val health = request(METHOD_GET, PATH_NOAUTH_HEALTH, null, includeAuth = false)
        if (health is SyncthingResult.Success) return true
        // A connect/timeout/TLS failure will repeat for the second probe too: don't
        // burn a second full timeout. Only an answered-but-odd health endpoint (404 on
        // older Syncthing, server error, ...) is worth an authenticated ping fallback.
        if (health is SyncthingResult.Unavailable ||
            health is SyncthingResult.InvalidInput ||
            health is SyncthingResult.AlreadyExists
        ) {
            return false
        }
        val ping = request(METHOD_GET, PATH_SYSTEM_PING, null, includeAuth = true)
        return ping is SyncthingResult.Success
    }

    // ---- reads ------------------------------------------------------------

    /** `GET /rest/system/status`. */
    fun getSystemStatus(): SyncthingResult<SystemStatus> =
        when (val r = request(METHOD_GET, PATH_SYSTEM_STATUS, null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "system/status").map { obj ->
                SystemStatus(
                    myID = obj.optString("myID", ""),
                    uptimeSeconds = obj.optLong("uptime", 0L),
                    startTime = obj.optStringOrNull("startTime"),
                    raw = obj,
                )
            }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }

    /** `GET /rest/system/version`. */
    fun getSystemVersion(): SyncthingResult<SystemVersion> =
        when (val r = request(METHOD_GET, PATH_SYSTEM_VERSION, null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "system/version").map { obj ->
                SystemVersion(version = obj.optStringOrNull("version"), raw = obj)
            }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }

    /**
     * `GET /rest/config` — entire configuration, UNMODIFIED. NOTE: the returned
     * JSON may contain `gui.apikey`, `gui.password`, `ldap`, and folder-device
     * `encryptionPassword`. Do not log it. Falls back to deprecated
     * `GET /rest/system/config` on HTTP 404 (Syncthing < 1.12). `/rest/config`
     * requires Syncthing v1.12+. No fabricated fields; see [SyncthingConfig].
     */
    fun getConfig(): SyncthingResult<SyncthingConfig> {
        val primary = request(METHOD_GET, PATH_CONFIG, null, includeAuth = true)
        return when (primary) {
            is SyncthingResult.Success -> parseObject(primary.value.body, "config").map { SyncthingConfig(it) }
            is SyncthingResult.NotFound -> {
                val legacy = request(METHOD_GET, PATH_SYSTEM_CONFIG_DEPRECATED, null, includeAuth = true)
                when (legacy) {
                    is SyncthingResult.Success -> parseObject(legacy.value.body, "config").map { SyncthingConfig(it) }
                    is SyncthingResult.Unavailable -> legacy
                    is SyncthingResult.Failed -> legacy
                    is SyncthingResult.InvalidInput -> legacy
                    is SyncthingResult.AlreadyExists -> legacy
                    is SyncthingResult.NotFound -> legacy
                }
            }
            is SyncthingResult.Unavailable -> primary
            is SyncthingResult.Failed -> primary
            is SyncthingResult.InvalidInput -> primary
            is SyncthingResult.AlreadyExists -> primary
        }
    }

    /** `GET /rest/config/folders`. */
    fun getFolders(): SyncthingResult<List<FolderEntry>> = getArray(PATH_CONFIG_FOLDERS, "folders") { FolderEntry(it) }

    /** `GET /rest/config/devices`. */
    fun getDevices(): SyncthingResult<List<DeviceEntry>> = getArray(PATH_CONFIG_DEVICES, "devices") { DeviceEntry(it) }

    /** `GET /rest/config/folders/{id}`. */
    fun getFolder(folderId: String): SyncthingResult<FolderEntry> {
        val id = folderId.trim()
        if (id.isEmpty()) return SyncthingResult.InvalidInput("folderId must not be blank")
        return when (val r = request(METHOD_GET, "$PATH_CONFIG_FOLDERS/${enc(id)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "folder").map { FolderEntry(it) }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }
    }

    /** `GET /rest/config/devices/{id}`. */
    fun getDevice(deviceId: String): SyncthingResult<DeviceEntry> {
        val normalized = normalizeDeviceId(deviceId)
        if (!isValidDeviceId(deviceId)) return SyncthingResult.InvalidInput("invalid Syncthing device ID")
        return when (val r = request(METHOD_GET, "$PATH_CONFIG_DEVICES/${enc(normalized)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "device").map { DeviceEntry(it) }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }
    }

    /** `GET /rest/config/restart-required` -> `{"requiresRestart":bool}`. v1.12+. */
    fun isRestartRequired(): SyncthingResult<Boolean> =
        when (val r = request(METHOD_GET, PATH_CONFIG_RESTART_REQUIRED, null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "restart-required").map { it.optBoolean("requiresRestart", false) }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }

    // ---- mutations (no overwriting) --------------------------------------

    /**
     * Add a device. NOT a silent overwrite: if a device with [deviceId] already
     * exists, returns [SyncthingResult.AlreadyExists] and changes nothing.
     * `POST /rest/config/devices`. Minimal secure defaults; we never set
     * `autoAcceptFolders`/`introducer`. The local device need not be added.
     *
     * @param deviceId canonical Syncthing device ID (base32 + Luhn check
     *   digits; 56 chars incl. dashes, or legacy 52; case/dash/space tolerant;
     *   '0'->'O','1'->'I','8'->'B' per Syncthing). Validated locally.
     * @param addresses e.g. `["dynamic"]` or `["tcp://192.0.2.1:22000"]`; these
     *   name the REMOTE device for syncing; unrelated to this client's localhost.
     * @param untrusted mark untrusted: then every shared folder needs
     *   `encryptionPassword` or `receiveencrypted`, see [setEncryptionPassword].
     */
    fun addDevice(
        deviceId: String,
        name: String = "",
        addresses: List<String> = listOf("dynamic"),
        compression: Compression = Compression.METADATA,
        untrusted: Boolean = false,
        paused: Boolean = false,
    ): SyncthingResult<DeviceEntry> {
        if (!isValidDeviceId(deviceId)) return SyncthingResult.InvalidInput("invalid Syncthing device ID")
        val normalized = normalizeDeviceId(deviceId)

        // No overwriting: refuse if already present.
        when (val existing = request(METHOD_GET, "$PATH_CONFIG_DEVICES/${enc(normalized)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> return SyncthingResult.AlreadyExists("device already exists; not overwritten")
            is SyncthingResult.NotFound -> Unit // proceed
            is SyncthingResult.Unavailable -> return existing
            is SyncthingResult.Failed -> return existing
            is SyncthingResult.InvalidInput -> return existing
            is SyncthingResult.AlreadyExists -> return existing
        }

        val body = org.json.JSONObject()
            .put("deviceID", normalized)
            .put("name", name)
            .put("addresses", org.json.JSONArray(addresses))
            .put("compression", compression.wire)
            .put("introducer", false)
            .put("skipIntroductionRemovals", false)
            .put("introducedBy", "")
            .put("paused", paused)
            .put("allowedNetworks", org.json.JSONArray())
            .put("autoAcceptFolders", false)
            .put("maxSendKbps", 0)
            .put("maxRecvKbps", 0)
            .put("ignoredFolders", org.json.JSONArray())
            .put("maxRequestKiB", 0)
            .put("untrusted", untrusted)
            .put("remoteGUIPort", 0)
            .put("numConnections", 0)

        return when (val r = request(METHOD_POST, PATH_CONFIG_DEVICES, body, includeAuth = true)) {
            is SyncthingResult.Success -> getDevice(normalized) // read back; honest verification
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }
    }

    /**
     * Add a folder. NOT a silent overwrite: if a folder with [id] already
     * exists, returns [SyncthingResult.AlreadyExists] and changes nothing.
     * `POST /rest/config/folders`. Server applies its own defaults for omitted
     * fields and adds the local device; shared devices must already exist
     * ([addDevice]) or Syncthing silently drops them (we don't claim otherwise;
     * verify with [getFolder]). Folder [path] is local; not sent to peers.
     *
     * @param sharedWith remote device IDs to share with (each validated). For an
     *   `untrusted` peer you then MUST [setEncryptionPassword] or use
     *   [FolderType.RECEIVE_ENCRYPTED], else Syncthing silently unshares it.
     */
    fun addFolder(
        id: String,
        path: String,
        label: String = id,
        type: FolderType = FolderType.SEND_RECEIVE,
        sharedWith: List<String> = emptyList(),
    ): SyncthingResult<FolderEntry> {
        val folderId = id.trim()
        if (folderId.isEmpty()) return SyncthingResult.InvalidInput("folder id must not be blank")
        if (path.isBlank()) return SyncthingResult.InvalidInput("folder path must not be blank")

        val sharedNormalized = ArrayList<String>(sharedWith.size)
        for (d in sharedWith) {
            if (!isValidDeviceId(d)) return SyncthingResult.InvalidInput("invalid shared device ID in sharedWith")
            sharedNormalized.add(normalizeDeviceId(d))
        }

        // No overwriting: refuse if already present.
        when (val existing = request(METHOD_GET, "$PATH_CONFIG_FOLDERS/${enc(folderId)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> return SyncthingResult.AlreadyExists("folder already exists; not overwritten")
            is SyncthingResult.NotFound -> Unit // proceed
            is SyncthingResult.Unavailable -> return existing
            is SyncthingResult.Failed -> return existing
            is SyncthingResult.InvalidInput -> return existing
            is SyncthingResult.AlreadyExists -> return existing
        }

        val devices = org.json.JSONArray()
        // local device is added automatically by Syncthing; shared devices must already exist.
        for (dev in sharedNormalized) {
            devices.put(
                org.json.JSONObject()
                    .put("deviceID", dev)
                    .put("introducedBy", "")
                    .put("encryptionPassword", ""),
            )
        }

        val body = org.json.JSONObject()
            .put("id", folderId)
            .put("label", label)
            .put("filesystemType", "basic")
            .put("path", path)
            .put("type", type.wire)
            .put("devices", devices)

        return when (val r = request(METHOD_POST, PATH_CONFIG_FOLDERS, body, includeAuth = true)) {
            is SyncthingResult.Success -> getFolder(folderId) // read back; honest verification
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }
    }

    /**
     * Set the Syncthing **`encryptionPassword`** for a folder shared with a
     * device. This is a SECRET (derives the untrusted-device encryption key
     * together with the folder ID). It is:
     *   - stored only in this in-memory call;
     *   - sent ONLY to loopback Syncthing in the request body;
     *   - NEVER logged, NEVER embedded in source, NEVER in any message;
     *   - NOT a top-level folder field — it lands in `folder.devices[].encryptionPassword`.
     *
     * Mechanics (verified): `GET /rest/config/folders/{id}`, then set
     * `encryptionPassword` on the matching `devices[]` entry for [deviceId]
     * (appending a share entry if absent), then `PUT /rest/config/folders/{id}`
     * the full folder back with ONLY that field changed (Syncthing PUT replaces
     * the folder; all other returned fields are preserved verbatim; PATCH is
     * avoided for Android/JDK `HttpURLConnection` portability), then re-`GET`
     * and VERIFY the password stuck. Returns [SyncthingResult.Failed] if it
     * didn't (e.g. Syncthing silently unshared an `untrusted` device, or the
     * device isn't known). The device MUST already exist ([addDevice]).
     * `encryptionPassword = ""` clears it (may cause untrusted unsharing;
     * verification then reports failure honestly). The peer must use the SAME
     * password + folder ID and folder type `receiveencrypted`.
     *
     * `PUT` sends the full folder; because `GET` returned it, nothing unrelated
     * is lost; concurrent edits are not guarded (read-before-write race).
     */
    fun setEncryptionPassword(
        folderId: String,
        deviceId: String,
        encryptionPassword: String,
    ): SyncthingResult<Unit> {
        val fid = folderId.trim()
        if (fid.isEmpty()) return SyncthingResult.InvalidInput("folderId must not be blank")
        if (!isValidDeviceId(deviceId)) return SyncthingResult.InvalidInput("invalid Syncthing device ID")
        val normalizedDevice = normalizeDeviceId(deviceId)

        // device must exist globally, else Syncthing silently drops the share.
        when (val dev = request(METHOD_GET, "$PATH_CONFIG_DEVICES/${enc(normalizedDevice)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> Unit
            is SyncthingResult.NotFound -> return SyncthingResult.NotFound("unknown device; addDevice first")
            is SyncthingResult.Unavailable -> return dev
            is SyncthingResult.Failed -> return dev
            is SyncthingResult.InvalidInput -> return dev
            is SyncthingResult.AlreadyExists -> return dev
        }

        // read current folder
        val folder = when (val r = request(METHOD_GET, "$PATH_CONFIG_FOLDERS/${enc(fid)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> when (val p = parseObject(r.value.body, "folder")) {
                is SyncthingResult.Success -> p.value
                is SyncthingResult.Unavailable -> return p
                is SyncthingResult.Failed -> return p
                is SyncthingResult.InvalidInput -> return p
                is SyncthingResult.AlreadyExists -> return p
                is SyncthingResult.NotFound -> return p
            }
            is SyncthingResult.NotFound -> return SyncthingResult.NotFound("unknown folder")
            is SyncthingResult.Unavailable -> return r
            is SyncthingResult.Failed -> return r
            is SyncthingResult.InvalidInput -> return r
            is SyncthingResult.AlreadyExists -> return r
        }

        // Build the updated folder in place: it was just parsed for this call and is not
        // shared, so no per-device JSON serialize+reparse round-trips are needed.
        val updated = folder
        val folderDevices = folder.optJSONArray("devices") ?: org.json.JSONArray().also { folder.put("devices", it) }
        var matched = false
        for (i in 0 until folderDevices.length()) {
            val entry = folderDevices.optJSONObject(i) ?: continue
            if (normalizeDeviceId(entry.optString("deviceID", "")) == normalizedDevice) {
                entry.put("encryptionPassword", encryptionPassword)
                matched = true
            }
        }
        if (!matched) {
            folderDevices.put(
                org.json.JSONObject()
                    .put("deviceID", normalizedDevice)
                    .put("introducedBy", "")
                    .put("encryptionPassword", encryptionPassword),
            )
        }

        // PUT whole folder (replaces; we send back everything + our one change)
        when (val r = request(METHOD_PUT, "$PATH_CONFIG_FOLDERS/${enc(fid)}", updated, includeAuth = true)) {
            is SyncthingResult.Success -> Unit
            is SyncthingResult.NotFound -> return SyncthingResult.NotFound("unknown folder")
            is SyncthingResult.Unavailable -> return r
            is SyncthingResult.Failed -> return r
            is SyncthingResult.InvalidInput -> return r
            is SyncthingResult.AlreadyExists -> return r
        }

        // verify honestly
        val verify = when (val r = request(METHOD_GET, "$PATH_CONFIG_FOLDERS/${enc(fid)}", null, includeAuth = true)) {
            is SyncthingResult.Success -> parseObject(r.value.body, "folder")
            is SyncthingResult.Unavailable -> return r
            is SyncthingResult.Failed -> return r
            is SyncthingResult.InvalidInput -> return r
            is SyncthingResult.AlreadyExists -> return r
            is SyncthingResult.NotFound -> return SyncthingResult.NotFound("unknown folder")
        }
        val appliedFolder = when (verify) {
            is SyncthingResult.Success -> verify.value
            is SyncthingResult.Unavailable -> return verify
            is SyncthingResult.Failed -> return verify
            is SyncthingResult.InvalidInput -> return verify
            is SyncthingResult.AlreadyExists -> return verify
            is SyncthingResult.NotFound -> return verify
        }
        val devices = appliedFolder.optJSONArray("devices") ?: org.json.JSONArray()
        var ok = false
        for (i in 0 until devices.length()) {
            val e = devices.optJSONObject(i) ?: continue
            if (normalizeDeviceId(e.optString("deviceID", "")) == normalizedDevice &&
                e.optString("encryptionPassword", "") == encryptionPassword
            ) {
                ok = true
                break
            }
        }
        return if (ok) {
            SyncthingResult.Success(Unit)
        } else {
            SyncthingResult.Failed(null, "encryptionPassword not applied (e.g. untrusted unshare); verified by re-read")
        }
    }

    // ---- internals --------------------------------------------------------

    private fun <T> getArray(path: String, what: String, map: (org.json.JSONObject) -> T): SyncthingResult<List<T>> =
        when (val r = request(METHOD_GET, path, null, includeAuth = true)) {
            is SyncthingResult.Success -> {
                try {
                    val arr = org.json.JSONArray(r.value.body)
                    val out = ArrayList<T>(arr.length())
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        out.add(map(o))
                    }
                    SyncthingResult.Success(out)
                } catch (e: JSONException) {
                    SyncthingResult.Failed(null, "malformed JSON array in $what response")
                }
            }
            is SyncthingResult.Unavailable -> r
            is SyncthingResult.Failed -> r
            is SyncthingResult.InvalidInput -> r
            is SyncthingResult.AlreadyExists -> r
            is SyncthingResult.NotFound -> r
        }

    /** Single blocking HTTP call. Never throws; never logs; never leaves loopback; key only in header; no redirects. */
    private fun request(
        method: String,
        path: String,
        jsonBody: org.json.JSONObject?,
        includeAuth: Boolean,
    ): SyncthingResult<RawResponse> {
        val url = try {
            URL(baseUrl + path)
        } catch (e: Exception) {
            return SyncthingResult.Unavailable("invalid local URL")
        }
        // defense in depth: never send secrets off-loopback, even if something upstream changes `path`.
        val hostNow = url.host?.lowercase() ?: return SyncthingResult.InvalidInput("no host")
        if (!isLoopbackLiteral(hostNow)) return SyncthingResult.InvalidInput("refusing non-loopback host")
        val scheme = url.protocol?.lowercase()
        if (tls && scheme != "https") return SyncthingResult.InvalidInput("TLS required")

        var conn: HttpURLConnection? = null
        return try {
            conn = url.openConnection() as HttpURLConnection
            conn.requestMethod = method
            conn.instanceFollowRedirects = false // never re-send X-API-Key anywhere
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.useCaches = false
            conn.doInput = true
            conn.setRequestProperty("Accept", "application/json")
            if (includeAuth) conn.setRequestProperty(HEADER_API_KEY, apiKey) // secret; loopback only; never logged
            if (conn is HttpsURLConnection) {
                pinnedSslSocketFactory?.let { conn.sslSocketFactory = it }
                pinnedHostnameVerifier?.let { conn.hostnameVerifier = it }
            }
            if (jsonBody != null) {
                val bytes = jsonBody.toString().toByteArray(StandardCharsets.UTF_8)
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                conn.setFixedLengthStreamingMode(bytes.size)
                conn.outputStream.use { it.write(bytes) }
            }

            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val declaredLength = conn.getHeaderField("Content-Length")?.toLongOrNull()
            if (declaredLength != null && declaredLength > MAX_RESPONSE_BODY_BYTES) {
                return SyncthingResult.Failed(status, "response body exceeds $MAX_RESPONSE_BODY_BYTES bytes")
            }
            val body = try {
                val capacity = declaredLength?.takeIf { it in 1L..MAX_RESPONSE_BODY_BYTES.toLong() }?.toInt()
                    ?: BODY_INITIAL_CAPACITY
                stream?.use { readBodyBounded(it, capacity) } ?: ""
            } catch (e: ResponseTooLarge) {
                return SyncthingResult.Failed(status, "response body exceeds $MAX_RESPONSE_BODY_BYTES bytes")
            }

            when {
                status in 200..299 -> SyncthingResult.Success(RawResponse(status, body))
                status == HTTP_NOT_FOUND -> SyncthingResult.NotFound(serverMessage(body) ?: "not found")
                status == HTTP_UNAUTHORIZED || status == HTTP_FORBIDDEN ->
                    SyncthingResult.Failed(status, "authentication failed; check local Syncthing API key (X-API-Key)")
                else -> SyncthingResult.Failed(status, serverMessage(body) ?: "Syncthing returned HTTP $status")
            }
        } catch (e: UnknownHostException) {
            SyncthingResult.Unavailable(shortReason("unknown host", e))
        } catch (e: ConnectException) {
            SyncthingResult.Unavailable(shortReason("connect", e))
        } catch (e: SocketTimeoutException) {
            SyncthingResult.Unavailable(shortReason("timeout", e))
        } catch (e: NoRouteToHostException) {
            SyncthingResult.Unavailable(shortReason("no route to host", e))
        } catch (e: SSLException) {
            SyncthingResult.Unavailable(shortReason("TLS", e)) // handshake/cert/self-signed; pin https-cert.pem
        } catch (e: SocketException) {
            SyncthingResult.Unavailable(shortReason("socket", e))
        } catch (e: java.net.ProtocolException) {
            SyncthingResult.Unavailable(shortReason("protocol", e))
        } catch (e: java.net.UnknownServiceException) {
            SyncthingResult.Unavailable(shortReason("service", e))
        } catch (e: SecurityException) {
            SyncthingResult.Unavailable(shortReason("security", e))
        } catch (e: IOException) {
            SyncthingResult.Unavailable(shortReason("io", e))
        } finally {
            try {
                conn?.disconnect()
            } catch (e: Throwable) {
                // no logging; nothing to do
            }
        }
    }

    private data class RawResponse(val httpStatus: Int, val body: String)

    /** Response body exceeded [MAX_RESPONSE_BODY_BYTES]; mapped to a Failed result. */
    private class ResponseTooLarge : Exception()

    /**
     * Read a response body with a hard byte cap. Decodes straight from the growable
     * buffer (`toString(charset)`), avoiding the extra `readBytes()` + `String` copies;
     * [initialCapacity] is the declared Content-Length when known, so it rarely grows.
     */
    private fun readBodyBounded(stream: java.io.InputStream, initialCapacity: Int): String {
        val out = java.io.ByteArrayOutputStream(initialCapacity)
        val buffer = ByteArray(BODY_CHUNK_BYTES)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            if (total > MAX_RESPONSE_BODY_BYTES) throw ResponseTooLarge()
            out.write(buffer, 0, read)
        }
        return out.toString(StandardCharsets.UTF_8.name())
    }

    // ---- companion --------------------------------------------------------

    companion object {

        const val DEFAULT_HOST = "127.0.0.1"
        const val DEFAULT_PORT = 8384

        /** Syncthing config `/rest/config` endpoints require Syncthing v1.12.0+. */
        const val MIN_SYNCTHING_VERSION_FOR_CONFIG_API = "1.12.0"

        /** Untrusted-device `encryptionPassword` + `receiveencrypted` require Syncthing v1.9.0+. */
        const val MIN_SYNCTHING_VERSION_FOR_ENCRYPTED_DEVICES = "1.9.0"

        private const val DEFAULT_CONNECT_TIMEOUT_MS = 5_000
        private const val DEFAULT_READ_TIMEOUT_MS = 10_000
        private const val MAX_MESSAGE_LEN = 300

        /** Response body cap; a larger body becomes an explicit Failed result. */
        private const val MAX_RESPONSE_BODY_BYTES = 8 * 1024 * 1024
        private const val BODY_CHUNK_BYTES = 8 * 1024
        private const val BODY_INITIAL_CAPACITY = 8 * 1024

        /** Control characters stripped from diagnostic text (C0 plus DEL). */
        private val CONTROL_CHARS = Regex("[\\x00-\\x1F\\x7F]")

        private const val HEADER_API_KEY = "X-API-Key"

        private const val METHOD_GET = "GET"
        private const val METHOD_POST = "POST"
        private const val METHOD_PUT = "PUT"

        private const val HTTP_NOT_FOUND = 404
        private const val HTTP_UNAUTHORIZED = 401
        private const val HTTP_FORBIDDEN = 403

        private const val PATH_NOAUTH_HEALTH = "/rest/noauth/health"
        private const val PATH_SYSTEM_PING = "/rest/system/ping"
        private const val PATH_SYSTEM_STATUS = "/rest/system/status"
        private const val PATH_SYSTEM_VERSION = "/rest/system/version"
        private const val PATH_CONFIG = "/rest/config"
        private const val PATH_SYSTEM_CONFIG_DEPRECATED = "/rest/system/config"
        private const val PATH_CONFIG_FOLDERS = "/rest/config/folders"
        private const val PATH_CONFIG_DEVICES = "/rest/config/devices"
        private const val PATH_CONFIG_RESTART_REQUIRED = "/rest/config/restart-required"

        private val LUHN_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

        /** `https://127.0.0.1:8384`. */
        fun localhost(
            apiKey: String,
            port: Int = DEFAULT_PORT,
            tls: Boolean = true,
            trustedCertificatePem: String? = null,
        ): SyncthingApi = SyncthingApi(
            apiKey = apiKey,
            host = DEFAULT_HOST,
            port = port,
            tls = tls,
            trustedCertificatePem = trustedCertificatePem,
        )

        /**
         * Build from a LOCAL Syncthing config directory (read-only): reads
         * `config.xml` `<configuration><gui><apikey>`, `@address`, `@tls`,
         * `@enabled`; pins `https-cert.pem` when TLS. Key is NOT copied out;
         * nothing is written. NOTE on Android you usually CANNOT read another
         * Syncthing app's private dir; then construct [SyncthingApi] with a
         * key/cert you obtained out-of-band, or run embedded Syncthing whose
         * config dir you own. Throws [IllegalArgumentException] on unreadable /
         * malformed / non-loopback / unsupported (e.g. UNIX-socket) config.
         *
         * The API key is read from Syncthing's own local file; it is never
         * logged or transmitted anywhere but loopback.
         */
        fun fromSyncthingConfigDir(
            configDir: File,
            portOverride: Int? = null,
            tlsOverride: Boolean? = null,
        ): SyncthingApi {
            val configXml = File(configDir, "config.xml")
            require(configXml.isFile) { "no readable config.xml in Syncthing config dir" }

            val doc = try {
                val dbf = DocumentBuilderFactory.newInstance()
                // harden against XXE; Android's parser may not support these -> ignore
                runCatching { dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) }
                runCatching { dbf.setFeature("http://xml.org/sax/features/external-general-entities", false) }
                runCatching { dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false) }
                dbf.isExpandEntityReferences = false
                dbf.newDocumentBuilder().parse(configXml)
            } catch (e: Exception) {
                throw IllegalArgumentException("failed to parse Syncthing config.xml", e)
            }

            val guiList = doc.getElementsByTagName("gui")
            require(guiList.length > 0) { "config.xml has no <gui> element" }
            val gui = guiList.item(0) as org.w3c.dom.Element

            val apiKey = childText(gui, "apikey")?.trim().orEmpty()
            require(apiKey.isNotBlank()) { "config.xml <gui><apikey> missing/blank" }

            val enabledAttr = gui.getAttribute("enabled").trim().lowercase()
            if (enabledAttr == "false") {
                // GUI/API disabled in Syncthing; still construct honestly; calls will be Unavailable.
            }

            val tlsAttr = gui.getAttribute("tls").trim().lowercase()
            val tlsFromConfig = tlsAttr == "true"
            val useTls = tlsOverride ?: tlsFromConfig

            val rawAddress = childText(gui, "address")?.trim().orEmpty().ifEmpty { "127.0.0.1:$DEFAULT_PORT" }
            require(!rawAddress.startsWith("/")) { "UNIX socket GUI address not supported by this TCP client" }
            require(!rawAddress.contains("://")) { "unexpected scheme in <gui><address>; expected host:port" }

            val (host, portFromConfig) = splitHostPort(rawAddress)
            val port = portOverride ?: portFromConfig ?: DEFAULT_PORT

            val certPem = if (useTls) {
                File(configDir, "https-cert.pem").takeIf { it.isFile }?.let { readTextSafe(it) }
            } else null

            return SyncthingApi(
                apiKey = apiKey,
                host = mapBindHostToLoopback(host),
                port = port,
                tls = useTls,
                trustedCertificatePem = certPem,
            )
        }

        // ---- device ID (faithful re-implementation of Syncthing protocol.DeviceID parsing) ----

        /**
         * Validate a Syncthing device ID exactly like Syncthing's
         * `protocol.DeviceID.UnmarshalText`: trim '=', uppercase, un-typeoify
         * ('0'->'O','1'->'I','8'->'B'), remove '-'/' '; length 56 (52 base32 +
         * 4 Luhn check digits, verified) or legacy 52 (no check digits); base32
         * alphabet `A-Z2-7`. Empty string is INVALID here (Syncthing's
         * EmptyDeviceID can't be added). No network.
         */
        fun isValidDeviceId(deviceId: String?): Boolean {
            if (deviceId == null) return false
            val s = normalizeDeviceId(deviceId)
            if (s.isEmpty()) return false
            return when (s.length) {
                DEVICE_ID_LENGTH + 4 -> { // 56: verify 4 Luhn check digits + alphabet
                    for (i in 0..3) {
                        val p = s.substring(i * 14, i * 14 + 13)
                        val expected = luhn32(p) ?: return false
                        if (s[i * 14 + 13] != expected) return false
                    }
                    true
                }
                DEVICE_ID_LENGTH -> s.all { codepoint32(it) != -1 } // legacy 52
                else -> false
            }
        }

        /** Syncthing canonicalization (no dashes, uppercase, un-typeoify, '=' trimmed). */
        fun normalizeDeviceId(deviceId: String): String {
            var s = deviceId.trim().trim('=').uppercase()
            s = s.replace("-", "").replace(" ", "")
            s = s.replace('0', 'O').replace('1', 'I').replace('8', 'B')
            return s
        }

        // ---- redaction (defense for anyone printing raw; we ourselves never log) ----

        /** Deep copy with secrets scrubbed. */
        fun redactSecrets(json: org.json.JSONObject): org.json.JSONObject {
            // Structural deep copy instead of JSONObject(json.toString()): no full
            // JSON serialize+reparse round-trip just to avoid mutating the input.
            val out = deepCopy(json) as org.json.JSONObject
            // gui secrets
            out.optJSONObject("gui")?.let { gui ->
                if (gui.has("apikey")) gui.put("apikey", REDACTED)
                if (gui.has("password")) gui.put("password", REDACTED)
                if (gui.has("user")) gui.put("user", REDACTED)
            }
            if (out.has("apikey")) out.put("apikey", REDACTED)
            if (out.has("password")) out.put("password", REDACTED)
            // ldap (may contain bind secrets); drop entirely
            if (out.has("ldap")) out.put("ldap", REDACTED)
            // folder device encryptionPassword
            val folders = out.optJSONArray("folders")
            if (folders != null) scrubEncryptionPasswords(folders)
            val defaults = out.optJSONObject("defaults")
            defaults?.optJSONObject("folder")?.optJSONArray("devices")?.let { scrubEncryptionPasswords(it) }
            return out
        }

        /** Deep copy of the JSON values org.json exposes (JSONObject, JSONArray, scalars, NULL). */
        private fun deepCopy(value: Any?): Any? = when (value) {
            is org.json.JSONObject -> org.json.JSONObject().also { copy ->
                for (key in value.keys()) copy.put(key, deepCopy(value.opt(key)))
            }
            is org.json.JSONArray -> org.json.JSONArray().also { copy ->
                for (i in 0 until value.length()) copy.put(deepCopy(value.opt(i)))
            }
            else -> value
        }

        private fun scrubEncryptionPasswords(folders: org.json.JSONArray) {
            // accepts either a folders array OR a devices array; scrub recursively
            for (i in 0 until folders.length()) {
                val f = folders.optJSONObject(i) ?: continue
                if (f.has("encryptionPassword")) f.put("encryptionPassword", REDACTED)
                val devices = f.optJSONArray("devices")
                if (devices != null) scrubEncryptionPasswords(devices)
            }
        }

        private const val REDACTED = "[REDACTED]"

        // ---- loopback enforcement ----

        /** Literal loopback only; NO DNS resolution (avoids rebinding); rejects everything else. */
        fun isLoopbackLiteral(hostRaw: String?): Boolean {
            val host = hostRaw?.trim()?.lowercase()?.removePrefix("[")?.removeSuffix("]") ?: return false
            if (host.isEmpty()) return false
            if (host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1") return true
            // IPv4 127.0.0.0/8 literal
            val parts = host.split('.')
            if (parts.size == 4 && parts[0] == "127") {
                return parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && (p.toIntOrNull() ?: -1) in 0..255 }
            }
            return false
        }

        private fun requireLoopback(host: String) {
            require(isLoopbackLiteral(host)) { "only literal loopback hosts are allowed (localhost, 127.0.0.0/8, ::1)" }
        }

        /** Syncthing binds to wildcard; CONNECT to loopback instead. */
        private fun mapBindHostToLoopback(host: String): String {
            val h = host.trim().lowercase().removePrefix("[").removeSuffix("]")
            return when (h) {
                "", "0.0.0.0", "*" -> "127.0.0.1"
                "::", "::0", "0:0:0:0:0:0:0:0" -> "::1"
                else -> host.trim().removePrefix("[").removeSuffix("]")
            }.also { requireLoopback(it) }
        }

        // ---- helpers ----

        private fun urlHost(host: String): String {
            val h = host.removePrefix("[").removeSuffix("]")
            return if (h.contains(':')) "[$h]" else h // IPv6
        }

        private fun enc(segment: String): String =
            URLEncoder.encode(segment, StandardCharsets.UTF_8.name())
                .replace("+", "%20")
                .replace("%7E", "~")

        private fun parseObject(body: String, what: String): SyncthingResult<org.json.JSONObject> =
            try {
                if (body.isBlank()) SyncthingResult.Failed(null, "empty $what response")
                else SyncthingResult.Success(org.json.JSONObject(body))
            } catch (e: JSONException) {
                SyncthingResult.Failed(null, "malformed JSON in $what response")
            }

        /** `map` on Success; re-widen everything else. */
        private fun <A, B> SyncthingResult<A>.map(f: (A) -> B): SyncthingResult<B> = when (this) {
            is SyncthingResult.Success -> SyncthingResult.Success(f(value))
            is SyncthingResult.Unavailable -> this
            is SyncthingResult.Failed -> this
            is SyncthingResult.InvalidInput -> this
            is SyncthingResult.AlreadyExists -> this
            is SyncthingResult.NotFound -> this
        }

        /** Server-provided error text ONLY (JSON `message` or plain-text http.Error), sanitized + capped; secret-free. */
        private fun serverMessage(body: String): String? {
            if (body.isBlank()) return null
            val raw = try {
                val obj = org.json.JSONObject(body)
                obj.optStringOrNull("message") ?: obj.optStringOrNull("error")
            } catch (e: JSONException) {
                body.trim()
            } ?: return null
            val cleaned = raw.replace(CONTROL_CHARS, " ").trim()
            if (cleaned.isEmpty()) return null
            return if (cleaned.length > MAX_MESSAGE_LEN) cleaned.substring(0, MAX_MESSAGE_LEN) + "…" else cleaned
        }

        private fun shortReason(kind: String, e: Throwable): String {
            // no stack, no request data, no secrets; message from the JDK/SSL layer only
            val m = e.message?.replace(CONTROL_CHARS, " ")?.trim()
            val base = "$kind: Syncthing unavailable" + (if (m.isNullOrEmpty()) "" else " ($m)")
            return if (base.length > MAX_MESSAGE_LEN) base.substring(0, MAX_MESSAGE_LEN) else base
        }

        private fun org.json.JSONObject.optStringOrNull(name: String): String? {
            if (!has(name) || isNull(name)) return null
            val v = optString(name, "")
            return v.ifEmpty { null }
        }

        internal fun jsonArrayObjects(arr: org.json.JSONArray?): List<org.json.JSONObject> {
            if (arr == null) return emptyList()
            val out = ArrayList<org.json.JSONObject>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i)
                if (o != null) out.add(o)
            }
            return out
        }

        private fun childText(parent: org.w3c.dom.Element, tag: String): String? {
            val nodes = parent.getElementsByTagName(tag)
            if (nodes.length == 0) return null
            return nodes.item(0).textContent
        }

        private fun readTextSafe(file: File): String? = try {
            file.readText(Charsets.UTF_8)
        } catch (e: Exception) {
            null
        }

        /** split `host:port`, `[v6]:port`, `host`, `[v6]`. No scheme. */
        private fun splitHostPort(address: String): Pair<String, Int?> {
            val a = address.trim()
            if (a.startsWith("[")) {
                val close = a.indexOf(']')
                require(close > 1) { "malformed IPv6 address in <gui><address>" }
                val host = a.substring(1, close)
                val rest = a.substring(close + 1)
                val port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() else null
                return host to port
            }
            val idx = a.lastIndexOf(':')
            return if (idx >= 0) {
                a.substring(0, idx) to a.substring(idx + 1).toIntOrNull()
            } else {
                a to null
            }
        }

        // ---- TLS pinning ----

        private fun buildPinnedFactory(pem: String?, tls: Boolean): SSLSocketFactory? {
            if (!tls || pem.isNullOrBlank()) return null
            val cert = parsePemCertificate(pem) ?: return null
            return try {
                val ks = KeyStore.getInstance(KeyStore.getDefaultType())
                ks.load(null, null)
                ks.setCertificateEntry("syncthing-https", cert)
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(ks)
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, tmf.trustManagers, SecureRandom())
                ctx.socketFactory
            } catch (e: Exception) {
                null // fall back to platform default trust; honest failure then occurs at handshake
            }
        }

        private fun parsePemCertificate(pem: String): Certificate? = try {
            java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(pem.byteInputStream(Charsets.UTF_8))
        } catch (e: Exception) {
            null
        }

        // ---- device ID luhn (faithful to Syncthing protocol luhn32) ----

        private fun codepoint32(c: Char): Int = when (c) {
            in 'A'..'Z' -> c - 'A'
            in '2'..'7' -> (c + 26) - '2'
            else -> -1
        }

        private fun luhn32(s: String): Char? {
            var factor = 1
            var sum = 0
            val n = 32
            for (c in s) {
                val codepoint = codepoint32(c)
                if (codepoint == -1) return null
                var addend = factor * codepoint
                factor = if (factor == 2) 1 else 2
                addend = addend / n + addend % n
                sum += addend
            }
            val remainder = sum % n
            val checkCodepoint = (n - remainder) % n
            return LUHN_BASE32[checkCodepoint]
        }

        private const val DEVICE_ID_LENGTH = 52
    }
}
