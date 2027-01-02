// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.credman

import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray

/**
 * Verified Digital Asset Links (DAL) association binding a native Android caller
 * ([packageName] + [signingCertSha256]) to a Relying Party's
 * `https://<rpId>/.well-known/assetlinks.json`.
 */
data class VerifiedDalAssociation(
    val rpId: String,
    val packageName: String,
    val signingCertSha256: ByteArray,
    val assetLinksJson: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VerifiedDalAssociation) return false
        return rpId == other.rpId &&
            packageName == other.packageName &&
            signingCertSha256.contentEquals(other.signingCertSha256) &&
            assetLinksJson == other.assetLinksJson
    }

    override fun hashCode(): Int {
        var result = rpId.hashCode()
        result = 31 * result + packageName.hashCode()
        result = 31 * result + signingCertSha256.contentHashCode()
        result = 31 * result + assetLinksJson.hashCode()
        return result
    }
}

/** Injectable HTTPS fetcher for `https://<rpId>/.well-known/assetlinks.json` (unit-testable). */
fun interface AssetLinksFetcher {
    suspend fun fetch(rpId: String): String?
}

/**
 * Fail-closed Digital Asset Links (DAL) verifier for Android Credential Manager native callers.
 *
 * Security invariants:
 * - Fetches `https://<rpId>/.well-known/assetlinks.json` strictly over HTTPS with redirects
 *   disabled (`instanceFollowRedirects = false`), HTTP 200 required, and a 256 KiB response cap.
 * - Rejects `localhost`, invalid RP IDs, invalid package names, and missing/empty signing info.
 * - Requires an explicit statement with relation `delegate_permission/common.get_login_creds`,
 *   `target.namespace == "android_app"`, exact `target.package_name`, and every active APK
 *   signing certificate's SHA-256 fingerprint present in `target.sha256_cert_fingerprints`.
 * - Fails closed (`null`) on any network, TLS, parse, or mismatch error.
 */
object DigitalAssetLinksVerifier {

    const val LOGIN_CREDS_RELATION: String = "delegate_permission/common.get_login_creds"
    private const val ANDROID_APP_NAMESPACE = "android_app"
    private const val MAX_ASSET_LINKS_BYTES = 256 * 1024
    private const val CONNECT_TIMEOUT_MS = 5_000
    private const val READ_TIMEOUT_MS = 5_000
    private const val CACHE_TTL_MS = 5 * 60 * 1_000L
    private const val MAX_CACHE_ENTRIES = 128
    private const val SHA256_BYTES = 32
    private const val MAX_PACKAGE_NAME_LENGTH = 255

    private val PACKAGE_SEGMENT_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*$")

    private data class CachedAssetLinks(
        val json: String,
        val expiresAtMs: Long,
    )

    private val cache = ConcurrentHashMap<String, CachedAssetLinks>()

    /** Default HTTPS fetcher enforcing TLS, no redirects, HTTP 200, and 256 KiB cap. */
    val defaultFetcher: AssetLinksFetcher = AssetLinksFetcher { rpId ->
        fetchAssetLinksOverHttps(rpId)
    }

    /** Clear the in-memory `assetlinks.json` cache (used in tests). */
    fun clearCache() {
        cache.clear()
    }

    /**
     * Authorize a non-browser [CallingAppInfo] for [rpId] via Digital Asset Links.
     *
     * Returns a [VerifiedDalAssociation] containing the verified certificate digest and raw
     * `assetlinks.json` (re-verified in Rust `arxiph-core`), or `null` on any failure.
     */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    suspend fun verifyCallingApp(
        rpId: String,
        callingAppInfo: CallingAppInfo?,
        fetcher: AssetLinksFetcher = defaultFetcher,
        useCache: Boolean = true,
    ): VerifiedDalAssociation? {
        if (callingAppInfo == null) return null
        val packageName = callingAppInfo.packageName.trim()
        val certDigests = extractSigningCertSha256Digests(callingAppInfo)
        if (certDigests.isEmpty()) return null
        return verify(
            rpId = rpId,
            packageName = packageName,
            signingCertSha256Digests = certDigests,
            fetcher = fetcher,
            useCache = useCache,
        )
    }

    /**
     * Fetch (with optional short-TTL cache) and verify `assetlinks.json` for [rpId],
     * [packageName], and [signingCertSha256Digests].
     */
    suspend fun verify(
        rpId: String,
        packageName: String,
        signingCertSha256Digests: List<ByteArray>,
        fetcher: AssetLinksFetcher = defaultFetcher,
        useCache: Boolean = true,
    ): VerifiedDalAssociation? {
        val cleanRpId = rpId.trim().lowercase()
        if (cleanRpId == "localhost" || !WebAuthnJsonCodec.isValidRpId(cleanRpId)) {
            return null
        }
        if (!isValidPackageName(packageName) || signingCertSha256Digests.isEmpty()) {
            return null
        }
        if (signingCertSha256Digests.any { it.size != SHA256_BYTES }) {
            return null
        }

        val now = System.currentTimeMillis()
        val json = if (useCache) {
            val hit = cache[cleanRpId]
            if (hit != null && hit.expiresAtMs > now) {
                hit.json
            } else {
                val fetched = runCatching { fetcher.fetch(cleanRpId) }.getOrNull() ?: return null
                if (fetched.toByteArray(Charsets.UTF_8).size <= MAX_ASSET_LINKS_BYTES) {
                    if (cache.size >= MAX_CACHE_ENTRIES) {
                        cache.clear()
                    }
                    cache[cleanRpId] = CachedAssetLinks(fetched, now + CACHE_TTL_MS)
                }
                fetched
            }
        } else {
            runCatching { fetcher.fetch(cleanRpId) }.getOrNull() ?: return null
        }

        return verifyStatementJson(
            rpId = cleanRpId,
            packageName = packageName,
            signingCertSha256Digests = signingCertSha256Digests,
            assetLinksJson = json,
        )
    }

    /**
     * Pure JSON verification of an `assetlinks.json` document against [rpId], [packageName],
     * and the calling APK's active [signingCertSha256Digests].
     *
     * Every digest in [signingCertSha256Digests] must appear in the matching statement's
     * `sha256_cert_fingerprints` (handling both single-signer and multi-signer APKs safely).
     */
    fun verifyStatementJson(
        rpId: String,
        packageName: String,
        signingCertSha256Digests: List<ByteArray>,
        assetLinksJson: String,
    ): VerifiedDalAssociation? {
        val cleanRpId = rpId.trim().lowercase()
        if (cleanRpId == "localhost" || !WebAuthnJsonCodec.isValidRpId(cleanRpId)) {
            return null
        }
        if (!isValidPackageName(packageName) || signingCertSha256Digests.isEmpty()) {
            return null
        }
        if (signingCertSha256Digests.any { it.size != SHA256_BYTES }) {
            return null
        }
        if (assetLinksJson.isEmpty() ||
            assetLinksJson.toByteArray(Charsets.UTF_8).size > MAX_ASSET_LINKS_BYTES
        ) {
            return null
        }

        val statements = runCatching { JSONArray(assetLinksJson) }.getOrNull() ?: return null
        for (i in 0 until statements.length()) {
            val stmt = statements.optJSONObject(i) ?: continue
            val relations = stmt.optJSONArray("relation") ?: continue
            var hasLoginCreds = false
            for (r in 0 until relations.length()) {
                if (relations.optString(r, "") == LOGIN_CREDS_RELATION) {
                    hasLoginCreds = true
                    break
                }
            }
            if (!hasLoginCreds) continue

            val target = stmt.optJSONObject("target") ?: continue
            if (target.optString("namespace", "") != ANDROID_APP_NAMESPACE) continue
            if (target.optString("package_name", "") != packageName) continue

            val fpArray = target.optJSONArray("sha256_cert_fingerprints") ?: continue
            val allowedDigests = mutableListOf<ByteArray>()
            for (f in 0 until fpArray.length()) {
                val parsed = parseColonHexSha256(fpArray.optString(f, ""))
                if (parsed != null) {
                    allowedDigests.add(parsed)
                }
            }
            if (allowedDigests.isEmpty()) continue

            val allSignersMatch = signingCertSha256Digests.all { signerDigest ->
                allowedDigests.any { allowed -> MessageDigest.isEqual(signerDigest, allowed) }
            }
            if (allSignersMatch) {
                return VerifiedDalAssociation(
                    rpId = cleanRpId,
                    packageName = packageName,
                    signingCertSha256 = signingCertSha256Digests.first().copyOf(),
                    assetLinksJson = assetLinksJson,
                )
            }
        }
        return null
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun extractSigningCertSha256Digests(callingAppInfo: CallingAppInfo): List<ByteArray> {
        val signingInfo = callingAppInfo.signingInfo
        val certs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.apkContentsSigners?.takeIf { it.isNotEmpty() }
                ?: signingInfo.signingCertificateHistory
        } ?: return emptyList()
        if (certs.isEmpty()) return emptyList()
        val md = MessageDigest.getInstance("SHA-256")
        return certs.map { signature ->
            md.reset()
            md.digest(signature.toByteArray())
        }
    }

    private suspend fun fetchAssetLinksOverHttps(rpId: String): String? = withContext(Dispatchers.IO) {
        val cleanRpId = rpId.trim().lowercase()
        if (cleanRpId == "localhost" || !WebAuthnJsonCodec.isValidRpId(cleanRpId)) {
            return@withContext null
        }
        var connection: HttpsURLConnection? = null
        try {
            val url = URL("https://$cleanRpId/.well-known/assetlinks.json")
            val conn = (url.openConnection() as? HttpsURLConnection) ?: return@withContext null
            connection = conn
            conn.instanceFollowRedirects = false
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.useCaches = false
            conn.setRequestProperty("Accept", "application/json")
            conn.connect()

            if (conn.responseCode != HttpURLConnection.HTTP_OK) {
                return@withContext null
            }
            val contentLength = conn.contentLengthLong
            if (contentLength > MAX_ASSET_LINKS_BYTES) {
                return@withContext null
            }

            conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_ASSET_LINKS_BYTES) {
                        return@withContext null
                    }
                    out.write(buf, 0, n)
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Throwable) {
            null
        } finally {
            connection?.disconnect()
        }
    }

    private fun isValidPackageName(pkg: String): Boolean {
        if (pkg.isEmpty() || pkg.length > MAX_PACKAGE_NAME_LENGTH || !pkg.contains('.')) {
            return false
        }
        return pkg.split('.').all { segment -> PACKAGE_SEGMENT_REGEX.matches(segment) }
    }

    private fun parseColonHexSha256(raw: String): ByteArray? {
        if (raw.length != SHA256_BYTES * 3 - 1) return null
        val out = ByteArray(SHA256_BYTES)
        for (i in 0 until SHA256_BYTES) {
            val offset = i * 3
            if (i > 0 && raw[offset - 1] != ':') return null
            val hi = hexNibble(raw[offset])
            val lo = hexNibble(raw[offset + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun hexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }
}
