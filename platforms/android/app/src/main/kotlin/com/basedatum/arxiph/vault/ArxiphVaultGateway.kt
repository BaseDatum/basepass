// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package com.basedatum.arxiph.vault

/**
 * Non-secret autofill / credential-provider candidate returned by [ArxiphVaultGateway.lookupForUri].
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
 * Revealed autofill credential secret returned by [ArxiphVaultGateway.revealCredential].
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
 * Generated time-based one-time password returned by [ArxiphVaultGateway.generateTotp].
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
 * WebAuthn credential creation parameters forwarded to [ArxiphVaultGateway.passkeyMakeCredential].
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
    val userVerified: Boolean = false,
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
            userVerificationRequired == other.userVerificationRequired &&
            userVerified == other.userVerified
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
        result = 31 * result + userVerified.hashCode()
        return result
    }
}

/**
 * WebAuthn credential creation output returned by [ArxiphVaultGateway.passkeyMakeCredential].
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
 * WebAuthn assertion parameters forwarded to [ArxiphVaultGateway.passkeyGetAssertion].
 */
data class PasskeyAssertionInput(
    val origin: String,
    val rpId: String,
    val challenge: ByteArray,
    val allowCredentialIds: List<ByteArray> = emptyList(),
    val userVerificationRequired: Boolean = true,
    val userVerified: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionInput) return false
        if (origin != other.origin ||
            rpId != other.rpId ||
            !challenge.contentEquals(other.challenge) ||
            userVerificationRequired != other.userVerificationRequired ||
            userVerified != other.userVerified ||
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
        result = 31 * result + userVerified.hashCode()
        return result
    }
}

/**
 * WebAuthn assertion output returned by [ArxiphVaultGateway.passkeyGetAssertion].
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
    val userVerified: Boolean = false,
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
            userVerificationRequired == other.userVerificationRequired &&
            userVerified == other.userVerified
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
        result = 31 * result + userVerified.hashCode()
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
    val userVerified: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionWithHashInput) return false
        if (origin != other.origin ||
            rpId != other.rpId ||
            !clientDataHash.contentEquals(other.clientDataHash) ||
            userVerificationRequired != other.userVerificationRequired ||
            userVerified != other.userVerified ||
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
        result = 31 * result + userVerified.hashCode()
        return result
    }
}

/**
 * Digital Asset Links proof binding a native Android caller to an RP's `assetlinks.json`.
 */
data class AndroidAssetLinkProof(
    val packageName: String,
    val signingCertSha256: ByteArray,
    val assetLinksJson: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AndroidAssetLinkProof) return false
        return packageName == other.packageName &&
            signingCertSha256.contentEquals(other.signingCertSha256) &&
            assetLinksJson == other.assetLinksJson
    }

    override fun hashCode(): Int {
        var result = packageName.hashCode()
        result = 31 * result + signingCertSha256.contentHashCode()
        result = 31 * result + assetLinksJson.hashCode()
        return result
    }
}

/**
 * WebAuthn credential creation parameters for a DAL-verified native Android caller.
 */
data class PasskeyCreateAndroidNativeInput(
    val rpId: String,
    val rpName: String? = null,
    val userId: ByteArray,
    val userName: String,
    val userDisplayName: String,
    val challenge: ByteArray,
    val pubKeyCredParams: List<Int> = emptyList(),
    val userVerificationRequired: Boolean = true,
    val userVerified: Boolean = false,
    val assetLinkProof: AndroidAssetLinkProof,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyCreateAndroidNativeInput) return false
        return rpId == other.rpId &&
            rpName == other.rpName &&
            userId.contentEquals(other.userId) &&
            userName == other.userName &&
            userDisplayName == other.userDisplayName &&
            challenge.contentEquals(other.challenge) &&
            pubKeyCredParams == other.pubKeyCredParams &&
            userVerificationRequired == other.userVerificationRequired &&
            userVerified == other.userVerified &&
            assetLinkProof == other.assetLinkProof
    }

    override fun hashCode(): Int {
        var result = rpId.hashCode()
        result = 31 * result + (rpName?.hashCode() ?: 0)
        result = 31 * result + userId.contentHashCode()
        result = 31 * result + userName.hashCode()
        result = 31 * result + userDisplayName.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + pubKeyCredParams.hashCode()
        result = 31 * result + userVerificationRequired.hashCode()
        result = 31 * result + userVerified.hashCode()
        result = 31 * result + assetLinkProof.hashCode()
        return result
    }
}

/**
 * WebAuthn assertion parameters for a DAL-verified native Android caller.
 */
data class PasskeyAssertionAndroidNativeInput(
    val rpId: String,
    val challenge: ByteArray,
    val allowCredentialIds: List<ByteArray> = emptyList(),
    val userVerificationRequired: Boolean = true,
    val userVerified: Boolean = false,
    val assetLinkProof: AndroidAssetLinkProof,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PasskeyAssertionAndroidNativeInput) return false
        if (rpId != other.rpId ||
            !challenge.contentEquals(other.challenge) ||
            userVerificationRequired != other.userVerificationRequired ||
            userVerified != other.userVerified ||
            assetLinkProof != other.assetLinkProof ||
            allowCredentialIds.size != other.allowCredentialIds.size
        ) {
            return false
        }
        return allowCredentialIds.indices.all { i ->
            allowCredentialIds[i].contentEquals(other.allowCredentialIds[i])
        }
    }

    override fun hashCode(): Int {
        var result = rpId.hashCode()
        result = 31 * result + challenge.contentHashCode()
        result = 31 * result + allowCredentialIds.fold(1) { acc, bytes ->
            31 * acc + bytes.contentHashCode()
        }
        result = 31 * result + userVerificationRequired.hashCode()
        result = 31 * result + userVerified.hashCode()
        result = 31 * result + assetLinkProof.hashCode()
        return result
    }
}

/**
 * Non-secret vault item list/search summary returned by `listItems` and `searchItems` (Seam §4.7).
 */
data class VaultItemSummary(
    val itemId: String,
    val vaultId: String,
    val itemType: String,
    val title: String,
    val subtitle: String? = null,
    val primaryDomain: String? = null,
    val favorite: Boolean = false,
    val hasTotp: Boolean = false,
    val hasPasskey: Boolean = false,
    val updatedAtMs: Long = 0L,
    val deletedAtMs: Long? = null,
) {
    fun asCredentialCandidate(): CredentialCandidate = CredentialCandidate(
        itemId = itemId,
        vaultId = vaultId,
        title = title,
        username = subtitle,
        primaryDomain = primaryDomain,
        hasTotp = hasTotp,
        hasPasskey = hasPasskey,
    )
}

/**
 * Editable vault item draft for mobile create/read/update flows (Seam §4.7).
 *
 * [toString] strictly redacts [password], [totpUri], and [notes].
 */
data class VaultItemDraft(
    val itemId: String? = null,
    val itemType: String = "login",
    val title: String,
    val username: String? = null,
    val password: String? = null,
    val urls: List<String> = emptyList(),
    val totpUri: String? = null,
    val notes: String? = null,
    val tags: List<String> = emptyList(),
    val favorite: Boolean = false,
) {
    override fun toString(): String =
        "VaultItemDraft(itemId=$itemId, itemType=$itemType, title=$title, username=$username, " +
            "password=[REDACTED], urls=${urls.size}, totpUri=[REDACTED], notes=[REDACTED], favorite=$favorite)"
}

/** Point-in-time Private Base sync observability snapshot (Seam §4.7). */
data class VaultSyncStatus(
    val connectedPeers: Int,
    val isStuck: Boolean,
    val fullySynced: Boolean,
    val parkedChanges: Long,
    val activeConditions: Int,
)

/** Summary returned by bounded background catch-up (`syncForAtMostMs`; Seam §4.7). */
data class VaultSyncWindowReport(
    val completed: Boolean,
    val budgetExhausted: Boolean,
    val resumed: Boolean,
    val recordsSent: Long,
    val recordsReceived: Long,
    val elapsedMs: Long,
    val lastError: String? = null,
)

/** Push wake registration payload (`fcm`, `unified_push`, `off`; Seam §4.7). */
data class VaultWakeConfig(
    val channel: String,
    val token: String,
    val bundleOrPackage: String,
    val apnsSandbox: Boolean = false,
) {
    override fun toString(): String =
        "VaultWakeConfig(channel=$channel, token=[REDACTED], bundleOrPackage=$bundleOrPackage)"
}

/**
 * Frozen Seam W5-S2 vault gateway abstraction shared between the Android host / Autofill /
 * Credential Manager services and JVM/instrumented test suites.
 */
interface ArxiphVaultGateway {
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
    suspend fun passkeyMakeCredentialAndroidNative(
        req: PasskeyCreateAndroidNativeInput,
        nowMs: Long,
    ): PasskeyCreateOutput
    suspend fun passkeyGetAssertionAndroidNative(
        req: PasskeyAssertionAndroidNativeInput,
    ): PasskeyAssertionOutput
    suspend fun shutdown()
}
