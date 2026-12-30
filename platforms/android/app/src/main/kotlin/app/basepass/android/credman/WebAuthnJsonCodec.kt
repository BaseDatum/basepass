// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android.credman

import app.basepass.android.vault.PasskeyAssertionInput
import app.basepass.android.vault.PasskeyAssertionOutput
import app.basepass.android.vault.PasskeyCreateInput
import app.basepass.android.vault.PasskeyCreateOutput
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure W3C WebAuthn JSON <-> [PasskeyCreateInput]/[PasskeyAssertionInput] codec used by
 * [BasePassCredentialProviderService] and [CredentialProviderActivity].
 *
 * Preserves Relying Party `pubKeyCredParams` COSE algorithm identifiers verbatim (including
 * post-quantum FIPS 204 ML-DSA-65 `-49` and ML-DSA-44 `-48`) so `basepass-ffi` always prefers
 * post-quantum passkeys whenever advertised by the Relying Party.
 */
object WebAuthnJsonCodec {

    private val VALID_RP_ID_REGEX = Regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

    /** Extract the Relying Party ID (`rp.id` or `rpId`) from a WebAuthn create/get JSON payload. */
    fun extractRpId(requestJson: String): String? {
        return try {
            val root = JSONObject(requestJson)
            val directRpId = root.optString("rpId", "").trim()
            if (directRpId.isNotEmpty()) {
                return directRpId.lowercase()
            }
            val nestedRpId = root.optJSONObject("rp")?.optString("id", "")?.trim().orEmpty()
            nestedRpId.lowercase().takeIf { it.isNotEmpty() }
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Resolve a canonical HTTPS origin for `basepass-ffi` RP ID + PSL validation.
     *
     * Prefers an OS-verified privileged browser origin (`https://...`) when provided; otherwise
     * derives `https://<rpId>` for native Android apps already verified against `rpId` by the
     * Android Credential Manager framework.
     */
    fun resolveNativeAndroidOrigin(signingCertSha256: ByteArray): String {
        require(signingCertSha256.size == 32) { "Signing certificate SHA-256 must be 32 bytes" }
        return "android:apk-key-hash:${encodeBase64Url(signingCertSha256)}"
    }

    fun resolveCanonicalOrigin(rpId: String, verifiedBrowserOrigin: String?): String {
        val candidate = verifiedBrowserOrigin?.trim()
        if (!candidate.isNullOrEmpty() &&
            (candidate.startsWith("https://") ||
                candidate.startsWith("http://localhost") ||
                candidate.startsWith("android:apk-key-hash:"))
        ) {
            return candidate
        }
        val cleanRpId = rpId.trim().lowercase()
        require(cleanRpId.isNotEmpty() && !cleanRpId.contains("..") && VALID_RP_ID_REGEX.matches(cleanRpId)) {
            "Invalid WebAuthn rpId"
        }
        return "https://$cleanRpId"
    }

    /** Parse `PublicKeyCredentialCreationOptionsJSON` into [PasskeyCreateInput]. */
    fun parseCreateRequest(requestJson: String, resolvedOrigin: String): PasskeyCreateInput {
        val root = JSONObject(requestJson)
        val rpObj = root.getJSONObject("rp")
        val rpId = rpObj.getString("id").trim().lowercase()
        val rpName = rpObj.optString("name", "").takeIf { it.isNotBlank() }

        val userObj = root.getJSONObject("user")
        val userId = decodeBase64Url(userObj.getString("id"))
        val userName = userObj.getString("name")
        val userDisplayName = userObj.optString("displayName", userName)

        val challenge = decodeBase64Url(root.getString("challenge"))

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

        val uvMode = root.optJSONObject("authenticatorSelection")
            ?.optString("userVerification", "preferred")
            ?.lowercase()
        val uvRequired = uvMode != "discouraged"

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
    fun parseAssertionRequest(requestJson: String, resolvedOrigin: String): PasskeyAssertionInput {
        val root = JSONObject(requestJson)
        val rpId = root.getString("rpId").trim().lowercase()
        val challenge = decodeBase64Url(root.getString("challenge"))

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

        val uvMode = root.optString("userVerification", "preferred").lowercase()
        val uvRequired = uvMode != "discouraged"

        return PasskeyAssertionInput(
            origin = resolveCanonicalOrigin(rpId, resolvedOrigin),
            rpId = rpId,
            challenge = challenge,
            allowCredentialIds = allowIds,
            userVerificationRequired = uvRequired,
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
}
