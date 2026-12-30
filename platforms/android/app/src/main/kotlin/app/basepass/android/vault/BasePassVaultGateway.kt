// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android.vault

/**
 * Non-secret autofill / credential-provider candidate returned by [BasePassVaultGateway.lookupForUri].
 */
data class CredentialCandidate(
    val itemId: String,
    val vaultId: String,
    val title: String,
    val username: String? = null,
    val primaryDomain: String? = null,
    val hasTotp: Boolean = false,
    val hasPasskey: Boolean = false,
)

/**
 * Revealed autofill credential secret returned by [BasePassVaultGateway.revealCredential].
 *
 * [toString] strictly redacts [password] and [totpCode] to prevent accidental leakage into
 * stack traces, diagnostics, or Android logs.
 */
data class RevealedCredential(
    val itemId: String,
    val username: String? = null,
    val password: String? = null,
    val totpCode: String? = null,
    val totpRemainingSecs: Int? = null,
) {
    override fun toString(): String =
        "RevealedCredential(itemId=$itemId, username=$username, password=[REDACTED], " +
            "totpCode=[REDACTED], totpRemainingSecs=$totpRemainingSecs)"
}

/**
 * Generated time-based one-time password returned by [BasePassVaultGateway.generateTotp].
 *
 * [toString] strictly redacts [code].
 */
data class GeneratedTotp(
    val code: String,
    val remainingSecs: Int,
    val periodSecs: Int,
) {
    override fun toString(): String =
        "GeneratedTotp(code=[REDACTED], remainingSecs=$remainingSecs, periodSecs=$periodSecs)"
}

/**
 * WebAuthn credential creation parameters forwarded to [BasePassVaultGateway.passkeyMakeCredential].
 */
data class PasskeyCreateInput(
    val origin: String,
    val rpId: String,
    val rpName: String? = null,
    val userId: ByteArray,
    val userName: String,
    val userDisplayName: String,
    val challenge: ByteArray,
    val pubKeyCredParams: List<Int> = emptyList(),
    val userVerificationRequired: Boolean = true,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyCreateInput) return false
        return origin == other.origin &&
            rpId == other.rpId &&
            rpName == other.rpName &&
            userId.contentEquals(other.userId) &&
            userName == other.userName &&
            userDisplayName == other.userDisplayName &&
            challenge.contentEquals(other.challenge) &&
            pubKeyCredParams == other.pubKeyCredParams &&
            userVerificationRequired == other.userVerificationRequired
    }

    override fun hashCode(): Int {
        var result = origin.hashCode()
        result = 31 * result + rpId.hashCode()
        result = 31 * result + (rpName?.hashCode() ?: 0)
        result = 31 * result + userId.contentHashCode()
        result = 31 * result + userName.hashCode()
        result = 31 * result + userDisplayName.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + pubKeyCredParams.hashCode()
        result = 31 * result + userVerificationRequired.hashCode()
        return result
    }
}

/**
 * WebAuthn credential creation output returned by [BasePassVaultGateway.passkeyMakeCredential].
 */
data class PasskeyCreateOutput(
    val credentialId: ByteArray,
    val attestationObject: ByteArray,
    val clientDataJson: ByteArray,
    val algorithm: Int,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyCreateOutput) return false
        return credentialId.contentEquals(other.credentialId) &&
            attestationObject.contentEquals(other.attestationObject) &&
            clientDataJson.contentEquals(other.clientDataJson) &&
            algorithm == other.algorithm
    }

    override fun hashCode(): Int {
        var result = credentialId.contentHashCode()
        result = 31 * result + attestationObject.contentHashCode()
        result = 31 * result + clientDataJson.contentHashCode()
        result = 31 * result + algorithm
        return result
    }
}

/**
 * WebAuthn assertion parameters forwarded to [BasePassVaultGateway.passkeyGetAssertion].
 */
data class PasskeyAssertionInput(
    val origin: String,
    val rpId: String,
    val challenge: ByteArray,
    val allowCredentialIds: List<ByteArray> = emptyList(),
    val userVerificationRequired: Boolean = true,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionInput) return false
        if (origin != other.origin ||
            rpId != other.rpId ||
            !challenge.contentEquals(other.challenge) ||
            userVerificationRequired != other.userVerificationRequired ||
            allowCredentialIds.size != other.allowCredentialIds.size
        ) {
            return false
        }
        return allowCredentialIds.indices.all { i ->
            allowCredentialIds[i].contentEquals(other.allowCredentialIds[i])
        }
    }

    override fun hashCode(): Int {
        var result = origin.hashCode()
        result = 31 * result + rpId.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + allowCredentialIds.fold(1) { acc, bytes ->
            31 * acc + bytes.contentHashCode()
        }
        result = 31 * result + userVerificationRequired.hashCode()
        return result
    }
}

/**
 * WebAuthn assertion output returned by [BasePassVaultGateway.passkeyGetAssertion].
 */
data class PasskeyAssertionOutput(
    val credentialId: ByteArray,
    val authenticatorData: ByteArray,
    val clientDataJson: ByteArray,
    val signature: ByteArray,
    val userHandle: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionOutput) return false
        val handleEqual = when {
            userHandle == null && other.userHandle == null -> true
            userHandle != null && other.userHandle != null -> userHandle.contentEquals(other.userHandle)
            else -> false
        }
        return credentialId.contentEquals(other.credentialId) &&
            authenticatorData.contentEquals(other.authenticatorData) &&
            clientDataJson.contentEquals(other.clientDataJson) &&
            signature.contentEquals(other.signature) &&
            handleEqual
    }

    override fun hashCode(): Int {
        var result = credentialId.contentHashCode()
        result = 31 * result + authenticatorData.contentHashCode()
        result = 31 * result + clientDataJson.contentHashCode()
        result = 31 * result + signature.contentHashCode()
        result = 31 * result + (userHandle?.contentHashCode() ?: 0)
        return result
    }
}

/**
 * WebAuthn credential creation parameters using a pre-hashed 32-byte SHA-256 `clientDataHash`
 * supplied by Android Credential Manager for privileged browsers.
 */
data class PasskeyCreateWithHashInput(
    val origin: String,
    val rpId: String,
    val rpName: String? = null,
    val userId: ByteArray,
    val userName: String,
    val userDisplayName: String,
    val clientDataHash: ByteArray,
    val pubKeyCredParams: List<Int> = emptyList(),
    val userVerificationRequired: Boolean = true,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyCreateWithHashInput) return false
        return origin == other.origin &&
            rpId == other.rpId &&
            rpName == other.rpName &&
            userId.contentEquals(other.userId) &&
            userName == other.userName &&
            userDisplayName == other.userDisplayName &&
            clientDataHash.contentEquals(other.clientDataHash) &&
            pubKeyCredParams == other.pubKeyCredParams &&
            userVerificationRequired == other.userVerificationRequired
    }

    override fun hashCode(): Int {
        var result = origin.hashCode()
        result = 31 * result + rpId.hashCode()
        result = 31 * result + (rpName?.hashCode() ?: 0)
        result = 31 * result + userId.contentHashCode()
        result = 31 * result + userName.hashCode()
        result = 31 * result + userDisplayName.hashCode()
        result = 31 * result + clientDataHash.contentHashCode()
        result = 31 * result + pubKeyCredParams.hashCode()
        result = 31 * result + userVerificationRequired.hashCode()
        return result
    }
}

/**
 * WebAuthn assertion parameters using a pre-hashed 32-byte SHA-256 `clientDataHash`
 * supplied by Android Credential Manager for privileged browsers.
 */
data class PasskeyAssertionWithHashInput(
    val origin: String,
    val rpId: String,
    val clientDataHash: ByteArray,
    val allowCredentialIds: List<ByteArray> = emptyList(),
    val userVerificationRequired: Boolean = true,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionWithHashInput) return false
        if (origin != other.origin ||
            rpId != other.rpId ||
            !clientDataHash.contentEquals(other.clientDataHash) ||
            userVerificationRequired != other.userVerificationRequired ||
            allowCredentialIds.size != other.allowCredentialIds.size
        ) {
            return false
        }
        return allowCredentialIds.indices.all { i ->
            allowCredentialIds[i].contentEquals(other.allowCredentialIds[i])
        }
    }

    override fun hashCode(): Int {
        var result = origin.hashCode()
        result = 31 * result + rpId.hashCode()
        result = 31 * result + clientDataHash.contentHashCode()
        result = 31 * result + allowCredentialIds.fold(1) { acc, bytes ->
            31 * acc + bytes.contentHashCode()
        }
        result = 31 * result + userVerificationRequired.hashCode()
        return result
    }
}

/**
 * Frozen Seam W5-S2 vault gateway abstraction shared between the Android host / Autofill /
 * Credential Manager services and JVM/instrumented test suites.
 */
interface BasePassVaultGateway {
    fun isLocked(): Boolean
    fun lock()
    fun unlockWithPassword(password: String)
    suspend fun lookupForUri(uri: String): List<CredentialCandidate>
    suspend fun revealCredential(itemId: String, nowUnixSecs: Long): RevealedCredential
    suspend fun generateTotp(itemId: String, nowUnixSecs: Long): GeneratedTotp
    suspend fun passkeyMakeCredential(req: PasskeyCreateInput, nowMs: Long): PasskeyCreateOutput
    suspend fun passkeyGetAssertion(req: PasskeyAssertionInput): PasskeyAssertionOutput
    suspend fun passkeyMakeCredentialWithClientDataHash(
        req: PasskeyCreateWithHashInput,
        nowMs: Long,
    ): PasskeyCreateOutput
    suspend fun passkeyGetAssertionWithClientDataHash(
        req: PasskeyAssertionWithHashInput,
    ): PasskeyAssertionOutput
    suspend fun shutdown()
}
