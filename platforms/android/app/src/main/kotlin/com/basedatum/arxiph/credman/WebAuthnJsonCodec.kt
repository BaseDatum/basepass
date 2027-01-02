// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.credman

import com.basedatum.arxiph.vault.AndroidAssetLinkProof
import com.basedatum.arxiph.vault.PasskeyAssertionAndroidNativeInput
import com.basedatum.arxiph.vault.PasskeyAssertionInput
import com.basedatum.arxiph.vault.PasskeyAssertionOutput
import com.basedatum.arxiph.vault.PasskeyAssertionWithHashInput
import com.basedatum.arxiph.vault.PasskeyCreateAndroidNativeInput
import com.basedatum.arxiph.vault.PasskeyCreateInput
import com.basedatum.arxiph.vault.PasskeyCreateOutput
import com.basedatum.arxiph.vault.PasskeyCreateWithHashInput
import java.net.URI
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure W3C WebAuthn JSON <-> [PasskeyCreateInput]/[PasskeyAssertionInput] codec used by
 * [ArxiphCredentialProviderService] and [CredentialProviderActivity].
 *
 * Preserves Relying Party `pubKeyCredParams` COSE algorithm identifiers verbatim (including
 * post-quantum FIPS 204 ML-DSA-65 `-49` and ML-DSA-44 `-48`) so `arxiph-ffi` always prefers
 * post-quantum passkeys whenever advertised by the Relying Party.
 */
object WebAuthnJsonCodec {

    private const val MAX_RP_ID_LENGTH = 253
    private const val MAX_DNS_LABEL_LENGTH = 63
    private const val CLIENT_DATA_HASH_BYTES = 32
    private const val ANDROID_ORIGIN_PREFIX = "android:apk-key-hash:"

    private val VALID_RP_ID_REGEX = Regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

    /**
     * Validate WebAuthn Relying Party ID syntax (DNS hostname or `localhost`).
     *
     * Rejects schemes, ports, paths, whitespace, IPv4/IPv6 literals, leading/trailing/double
     * dots, overlong labels, and bare single-label TLDs other than `localhost`.
     * Full Public Suffix List validation is additionally enforced in Rust `arxiph-core`.
     */
    fun isValidRpId(rpId: String): Boolean {
        if (rpId.isEmpty() || rpId != rpId.trim() || rpId.length > MAX_RP_ID_LENGTH) {
            return false
        }
        val lower = rpId.lowercase()
        if (lower.contains("..") || !VALID_RP_ID_REGEX.matches(lower)) {
            return false
        }
        if (lower == "localhost") {
            return true
        }
        val labels = lower.split('.')
        if (labels.size < 2) {
            return false
        }
        for (label in labels) {
            if (label.isEmpty() ||
                label.length > MAX_DNS_LABEL_LENGTH ||
                label.startsWith('-') ||
                label.endsWith('-')
            ) {
                return false
            }
        }
        // Reject IPv4 literals (e.g., 127.0.0.1) and numeric-only TLDs.
        val tld = labels.last()
        if (tld.all { it.isDigit() }) {
            return false
        }
        return true
    }

    /**
     * Extract and validate the Relying Party ID (`rpId` or `rp.id`) from a WebAuthn create/get
     * JSON payload, returning `null` if absent or syntactically invalid.
     */
    fun extractRpId(requestJson: String): String? {
        return try {
            val root = JSONObject(requestJson)
            val directRpId = root.optString("rpId", "").trim()
            val candidate = if (directRpId.isNotEmpty()) {
                directRpId.lowercase()
            } else {
                root.optJSONObject("rp")?.optString("id", "")?.trim()?.lowercase().orEmpty()
            }
            candidate.takeIf { isValidRpId(it) }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Encode an Android APK signing certificate SHA-256 digest as a canonical FIDO/WebAuthn
     * native Android origin (`android:apk-key-hash:<base64url>`).
     */
    fun resolveNativeAndroidOrigin(signingCertSha256: ByteArray): String {
        require(signingCertSha256.size == CLIENT_DATA_HASH_BYTES) {
            "Signing certificate SHA-256 must be 32 bytes"
        }
        return "$ANDROID_ORIGIN_PREFIX${encodeBase64Url(signingCertSha256)}"
    }

    /**
     * Resolve and validate a canonical web WebAuthn origin for `arxiph-ffi` RP ID + PSL validation.
     *
     * Strictly fail-closed:
     * - Always validates [rpId] syntax first.
     * - Requires a non-null, non-blank OS-verified privileged browser origin (`https://...` whose
     *   host equals [rpId] or is a subdomain of [rpId], or `http://localhost` strictly for
     *   `rpId == "localhost"`).
     * - Rejects `null`, blank strings, unverified `android:apk-key-hash:` origins, non-HTTPS
     *   schemes, and cross-origin mismatches with [IllegalArgumentException]. Native Android
     *   callers must use [DigitalAssetLinksVerifier] and [parseCreateAndroidNativeRequest] /
     *   [parseAssertionAndroidNativeRequest].
     */
    fun resolveCanonicalOrigin(rpId: String, verifiedBrowserOrigin: String?): String {
        val cleanRpId = rpId.trim().lowercase()
        require(isValidRpId(cleanRpId)) {
            "Invalid WebAuthn rpId"
        }

        val candidate = verifiedBrowserOrigin?.trim()
        require(!candidate.isNullOrEmpty()) {
            "Missing verified WebAuthn browser origin"
        }
        require(!candidate.startsWith(ANDROID_ORIGIN_PREFIX)) {
            "Native Android origins require verified Digital Asset Links, not resolveCanonicalOrigin"
        }

        if (candidate.startsWith("https://")) {
            val uri = runCatching { URI(candidate) }.getOrNull()
                ?: throw IllegalArgumentException("Invalid WebAuthn origin URL")
            val host = uri.host?.lowercase()
                ?: throw IllegalArgumentException("WebAuthn origin missing host")
            require(uri.userInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
                "WebAuthn origin must not contain userinfo, query, or fragment"
            }
            require(host == cleanRpId || host.endsWith(".$cleanRpId")) {
                "WebAuthn origin host does not match rpId"
            }
            return candidate
        }
        if (candidate.startsWith("http://localhost")) {
            val uri = runCatching { URI(candidate) }.getOrNull()
                ?: throw IllegalArgumentException("Invalid localhost WebAuthn origin")
            require(uri.userInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
                "WebAuthn origin must not contain userinfo, query, or fragment"
            }
            require(cleanRpId == "localhost" && uri.host?.lowercase() == "localhost") {
                "http://localhost origin is only valid for rpId localhost"
            }
            return candidate
        }

        throw IllegalArgumentException("Unsupported WebAuthn origin scheme")
    }

    /** Parse `PublicKeyCredentialCreationOptionsJSON` into [PasskeyCreateInput]. */
    fun parseCreateRequest(
        requestJson: String,
        resolvedOrigin: String,
        userVerified: Boolean = false,
    ): PasskeyCreateInput {
        val root = JSONObject(requestJson)
        val rpObj = root.getJSONObject("rp")
        val rpId = rpObj.getString("id").trim().lowercase()
        val rpName = rpObj.optString("name", "").takeIf { it.isNotBlank() }

        val userObj = root.getJSONObject("user")
        val userId = decodeBase64Url(userObj.getString("id"))
        val userName = userObj.getString("name")
        val userDisplayName = userObj.optString("displayName", userName)

        val challenge = decodeBase64Url(root.getString("challenge"))
        val algorithms = parsePubKeyCredParams(root)
        val uvRequired = parseCreateUserVerification(root)

        return PasskeyCreateInput(
            origin = resolveCanonicalOrigin(rpId, resolvedOrigin),
            rpId = rpId,
            rpName = rpName,
            userId = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            challenge = challenge,
            pubKeyCredParams = algorithms,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
        )
    }

    /**
     * Parse `PublicKeyCredentialCreationOptionsJSON` paired with a pre-hashed 32-byte SHA-256
     * `clientDataHash` (supplied by Android Credential Manager for privileged browsers) without
     * re-hashing or requiring a redundant raw `challenge`.
     */
    fun parseCreateWithHashRequest(
        requestJson: String,
        resolvedOrigin: String,
        clientDataHash: ByteArray,
        userVerified: Boolean = false,
    ): PasskeyCreateWithHashInput {
        require(clientDataHash.size == CLIENT_DATA_HASH_BYTES) {
            "WebAuthn clientDataHash must be exactly 32 bytes"
        }
        val root = JSONObject(requestJson)
        val rpObj = root.getJSONObject("rp")
        val rpId = rpObj.getString("id").trim().lowercase()
        val rpName = rpObj.optString("name", "").takeIf { it.isNotBlank() }

        val userObj = root.getJSONObject("user")
        val userId = decodeBase64Url(userObj.getString("id"))
        val userName = userObj.getString("name")
        val userDisplayName = userObj.optString("displayName", userName)

        val algorithms = parsePubKeyCredParams(root)
        val uvRequired = parseCreateUserVerification(root)

        return PasskeyCreateWithHashInput(
            origin = resolveCanonicalOrigin(rpId, resolvedOrigin),
            rpId = rpId,
            rpName = rpName,
            userId = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            clientDataHash = clientDataHash.copyOf(),
            pubKeyCredParams = algorithms,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
        )
    }

    /**
     * Parse `PublicKeyCredentialCreationOptionsJSON` for a DAL-verified native Android caller.
     */
    fun parseCreateAndroidNativeRequest(
        requestJson: String,
        dal: VerifiedDalAssociation,
        userVerified: Boolean = false,
    ): PasskeyCreateAndroidNativeInput {
        val root = JSONObject(requestJson)
        val rpObj = root.getJSONObject("rp")
        val rpId = rpObj.getString("id").trim().lowercase()
        require(rpId == dal.rpId) {
            "Verified Digital Asset Links rpId does not match request rp.id"
        }
        val rpName = rpObj.optString("name", "").takeIf { it.isNotBlank() }

        val userObj = root.getJSONObject("user")
        val userId = decodeBase64Url(userObj.getString("id"))
        val userName = userObj.getString("name")
        val userDisplayName = userObj.optString("displayName", userName)

        val challenge = decodeBase64Url(root.getString("challenge"))
        val algorithms = parsePubKeyCredParams(root)
        val uvRequired = parseCreateUserVerification(root)

        return PasskeyCreateAndroidNativeInput(
            rpId = rpId,
            rpName = rpName,
            userId = userId,
            userName = userName,
            userDisplayName = userDisplayName,
            challenge = challenge,
            pubKeyCredParams = algorithms,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
            assetLinkProof = AndroidAssetLinkProof(
                packageName = dal.packageName,
                signingCertSha256 = dal.signingCertSha256.copyOf(),
                assetLinksJson = dal.assetLinksJson,
            ),
        )
    }

    /** Encode [PasskeyCreateOutput] as W3C WebAuthn `RegistrationResponseJSON`. */
    fun encodeCreateResponse(output: PasskeyCreateOutput): String {
        val credIdB64 = encodeBase64Url(output.credentialId)
        val clientDataBytes = if (output.clientDataJson.isEmpty()) {
            "<placeholder>".toByteArray(Charsets.UTF_8)
        } else {
            output.clientDataJson
        }
        val responseObj = JSONObject().apply {
            put("clientDataJSON", encodeBase64Url(clientDataBytes))
            put("attestationObject", encodeBase64Url(output.attestationObject))
            put("transports", JSONArray().put("internal").put("hybrid"))
            put("publicKeyAlgorithm", output.algorithm)
        }
        return JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put("response", responseObj)
            put("clientExtensionResults", JSONObject())
        }.toString()
    }

    /** Parse `PublicKeyCredentialRequestOptionsJSON` into [PasskeyAssertionInput]. */
    fun parseAssertionRequest(
        requestJson: String,
        resolvedOrigin: String,
        userVerified: Boolean = false,
    ): PasskeyAssertionInput {
        val root = JSONObject(requestJson)
        val rpId = root.getString("rpId").trim().lowercase()
        val challenge = decodeBase64Url(root.getString("challenge"))
        val allowIds = parseAllowCredentialIds(root)
        val uvMode = root.optString("userVerification", "preferred").lowercase()
        val uvRequired = uvMode != "discouraged"

        return PasskeyAssertionInput(
            origin = resolveCanonicalOrigin(rpId, resolvedOrigin),
            rpId = rpId,
            challenge = challenge,
            allowCredentialIds = allowIds,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
        )
    }

    /**
     * Parse `PublicKeyCredentialRequestOptionsJSON` paired with a pre-hashed 32-byte SHA-256
     * `clientDataHash` (supplied by Android Credential Manager for privileged browsers) without
     * re-hashing or requiring a redundant raw `challenge`.
     */
    fun parseAssertionWithHashRequest(
        requestJson: String,
        resolvedOrigin: String,
        clientDataHash: ByteArray,
        userVerified: Boolean = false,
    ): PasskeyAssertionWithHashInput {
        require(clientDataHash.size == CLIENT_DATA_HASH_BYTES) {
            "WebAuthn clientDataHash must be exactly 32 bytes"
        }
        val root = JSONObject(requestJson)
        val rpId = root.getString("rpId").trim().lowercase()
        val allowIds = parseAllowCredentialIds(root)
        val uvMode = root.optString("userVerification", "preferred").lowercase()
        val uvRequired = uvMode != "discouraged"

        return PasskeyAssertionWithHashInput(
            origin = resolveCanonicalOrigin(rpId, resolvedOrigin),
            rpId = rpId,
            clientDataHash = clientDataHash.copyOf(),
            allowCredentialIds = allowIds,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
        )
    }

    /**
     * Parse `PublicKeyCredentialRequestOptionsJSON` for a DAL-verified native Android caller.
     */
    fun parseAssertionAndroidNativeRequest(
        requestJson: String,
        dal: VerifiedDalAssociation,
        userVerified: Boolean = false,
    ): PasskeyAssertionAndroidNativeInput {
        val root = JSONObject(requestJson)
        val rpId = root.getString("rpId").trim().lowercase()
        require(rpId == dal.rpId) {
            "Verified Digital Asset Links rpId does not match request rpId"
        }
        val challenge = decodeBase64Url(root.getString("challenge"))
        val allowIds = parseAllowCredentialIds(root)
        val uvMode = root.optString("userVerification", "preferred").lowercase()
        val uvRequired = uvMode != "discouraged"

        return PasskeyAssertionAndroidNativeInput(
            rpId = rpId,
            challenge = challenge,
            allowCredentialIds = allowIds,
            userVerificationRequired = uvRequired,
            userVerified = userVerified,
            assetLinkProof = AndroidAssetLinkProof(
                packageName = dal.packageName,
                signingCertSha256 = dal.signingCertSha256.copyOf(),
                assetLinksJson = dal.assetLinksJson,
            ),
        )
    }

    /** Encode [PasskeyAssertionOutput] as W3C WebAuthn `AuthenticationResponseJSON`. */
    fun encodeAssertionResponse(output: PasskeyAssertionOutput): String {
        val credIdB64 = encodeBase64Url(output.credentialId)
        val clientDataBytes = if (output.clientDataJson.isEmpty()) {
            "<placeholder>".toByteArray(Charsets.UTF_8)
        } else {
            output.clientDataJson
        }
        val responseObj = JSONObject().apply {
            put("clientDataJSON", encodeBase64Url(clientDataBytes))
            put("authenticatorData", encodeBase64Url(output.authenticatorData))
            put("signature", encodeBase64Url(output.signature))
            output.userHandle?.let { handle ->
                put("userHandle", encodeBase64Url(handle))
            }
        }
        return JSONObject().apply {
            put("id", credIdB64)
            put("rawId", credIdB64)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put("response", responseObj)
            put("clientExtensionResults", JSONObject())
        }.toString()
    }

    fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeBase64Url(encoded: String): ByteArray {
        val trimmed = encoded.trim()
        require(trimmed.isNotEmpty()) { "Base64URL value must not be empty" }
        return Base64.getUrlDecoder().decode(trimmed)
    }

    private fun parsePubKeyCredParams(root: JSONObject): List<Int> {
        val algorithms = mutableListOf<Int>()
        val paramsArray = root.optJSONArray("pubKeyCredParams")
        if (paramsArray != null) {
            for (i in 0 until paramsArray.length()) {
                val entry = paramsArray.optJSONObject(i) ?: continue
                if (entry.optString("type", "public-key") == "public-key" && entry.has("alg")) {
                    algorithms.add(entry.getInt("alg"))
                }
            }
        }
        return algorithms
    }

    private fun parseCreateUserVerification(root: JSONObject): Boolean {
        val uvMode = root.optJSONObject("authenticatorSelection")
            ?.optString("userVerification", "preferred")
            ?.lowercase()
        return uvMode != "discouraged"
    }

    private fun parseAllowCredentialIds(root: JSONObject): List<ByteArray> {
        val allowIds = mutableListOf<ByteArray>()
        val allowArray = root.optJSONArray("allowCredentials")
        if (allowArray != null) {
            for (i in 0 until allowArray.length()) {
                val entry = allowArray.optJSONObject(i) ?: continue
                val idStr = entry.optString("id", "").trim()
                if (idStr.isNotEmpty()) {
                    allowIds.add(decodeBase64Url(idStr))
                }
            }
        }
        return allowIds
    }
}
