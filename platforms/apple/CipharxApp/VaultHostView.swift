// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import CipharxShared
import CipharxTokens
import SwiftUI

/// Multiplatform iOS 17+ / macOS 14+ host workspace styled strictly with canonical Faience
/// `CipharxTokens` (Dark Ink / Obsidian Ink / Bone / Faience turquoise; zero raw hex) and
/// full Wave 10 §4.7 vault CRUD, TOTP, biometric/passkey security, and sync / device linking (`G07`).
public struct VaultHostView: View {
    @ObservedObject var session: AppSessionModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    @State private var masterPasswordInput = ""
    @State private var inviteInput = ""
    @State private var showEditorSheet = false
    @State private var editorDraft = VaultItemDraft()
    @State private var showSecuritySheet = false
    @State private var showSyncSheet = false

    public init(session: AppSessionModel) {
        self.session = session
    }

    private var palette: CipharxPalette {
        CipharxAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                palette.bg.color.ignoresSafeArea()

                if session.isLocked {
                    lockView
                } else {
                    unlockedWorkspaceView
                }
            }
            .navigationTitle("CiphArx")
            .toolbar {
                if !session.isLocked {
                    ToolbarItem(placement: .automatic) {
                        Button {
                            editorDraft = VaultItemDraft()
                            showEditorSheet = true
                        } label: {
                            Label("New Item", systemImage: "plus")
                        }
                        .accessibilityIdentifier("cipharx.newItemButton")
                    }
                    ToolbarItem(placement: .automatic) {
                        Button {
                            showSyncSheet = true
                            Task { await session.refreshSyncStatus() }
                        } label: {
                            Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .accessibilityIdentifier("cipharx.syncSheetButton")
                    }
                    ToolbarItem(placement: .automatic) {
                        Button {
                            showSecuritySheet = true
                        } label: {
                            Label("Security", systemImage: "shield.lefthalf.filled")
                        }
                        .accessibilityIdentifier("cipharx.securitySheetButton")
                    }
                    ToolbarItem(placement: .automatic) {
                        Button {
                            Task { await session.lockVault() }
                        } label: {
                            Label("Lock", systemImage: "lock.fill")
                        }
                        .accessibilityIdentifier("cipharx.lockButton")
                    }
                }
            }
            .sheet(isPresented: $showEditorSheet) {
                ItemEditorSheet(
                    draft: $editorDraft,
                    palette: palette,
                    onGeneratePassword: { length, symbols in
                        await session.generatePassword(length: length, symbols: symbols)
                    },
                    onSave: { draft in
                        let saved = await session.saveItemDraft(draft)
                        if saved {
                            showEditorSheet = false
                        }
                    },
                    onCancel: {
                        showEditorSheet = false
                    }
                )
            }
            .sheet(isPresented: $showSecuritySheet) {
                SecuritySettingsSheet(session: session, palette: palette) {
                    showSecuritySheet = false
                }
            }
            .sheet(isPresented: $showSyncSheet) {
                SyncAndLinkingSheet(session: session, palette: palette) {
                    showSyncSheet = false
                }
            }
        }
        .tint(palette.primary.color)
    }

    // MARK: - Lock Screen

    private var lockView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 5) {
                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                    HStack(spacing: CipharxTokens.Metrics.spacingUnit * 3) {
                        Image(systemName: "lock.shield.fill")
                            .font(.title)
                            .foregroundStyle(palette.primary.color)
                            .accessibilityHidden(true)
                        Text("CiphArx Vault")
                            .font(.title2.weight(.semibold))
                            .foregroundStyle(palette.text.color)
                    }

                    Text("Encrypted end-to-end on Private Base. Authenticate to unlock credentials and passkeys.")
                        .font(.body)
                        .foregroundStyle(palette.textMuted.color)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                        CipharxStatusBadge(
                            systemImage: "lock.fill",
                            text: "Locked",
                            tone: .neutral,
                            palette: palette
                        )
                        CipharxStatusBadge(
                            systemImage: "checkmark.shield.fill",
                            text: "Post-Quantum Ready",
                            tone: .accent,
                            palette: palette
                        )
                        if session.parkedBatchCount > 0 {
                            CipharxStatusBadge(
                                systemImage: "tray.and.arrow.down.fill",
                                text: "\(session.parkedBatchCount) Parked",
                                tone: .accent,
                                palette: palette
                            )
                        }
                    }
                }

                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 3) {
                    Text("Master Password")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(palette.text.color)

                    SecureField("Enter master password", text: $masterPasswordInput)
                        .textFieldStyle(.plain)
                        .padding(CipharxTokens.Metrics.spacingUnit * 3)
                        .background(palette.surfaceWell.color)
                        .foregroundStyle(palette.text.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                                .stroke(palette.borderControl.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                        .accessibilityIdentifier("cipharx.masterPasswordField")
                        .onSubmit {
                            submitMasterPasswordUnlock()
                        }

                    Button {
                        submitMasterPasswordUnlock()
                    } label: {
                        HStack {
                            Image(systemName: "lock.open.fill")
                                .accessibilityHidden(true)
                            Text("Unlock Vault")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                        .background(palette.primary.color)
                        .foregroundStyle(palette.primaryFg.color)
                        .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                    }
                    .buttonStyle(.plain)
                    .disabled(session.isBusy || masterPasswordInput.isEmpty)
                    .accessibilityIdentifier("cipharx.unlockButton")

                    if session.isBiometricAvailable {
                        Button {
                            Task { await session.unlockWithBiometric() }
                        } label: {
                            HStack {
                                Image(systemName: "faceid")
                                    .accessibilityHidden(true)
                                Text("Unlock with Biometrics")
                                    .fontWeight(.medium)
                            }
                            .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                            .background(palette.surfaceMuted.color)
                            .foregroundStyle(palette.text.color)
                            .overlay(
                                RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                                    .stroke(palette.border.color, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                        }
                        .buttonStyle(.plain)
                        .disabled(session.isBusy)
                        .accessibilityIdentifier("cipharx.biometricUnlockButton")
                    }

                    if session.supportsPasskeyPrf {
                        Button {
                            Task { await session.unlockWithPasskeyPrf() }
                        } label: {
                            HStack {
                                Image(systemName: "person.badge.key.fill")
                                    .accessibilityHidden(true)
                                Text("Unlock with Passkey PRF")
                                    .fontWeight(.medium)
                            }
                            .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                            .background(palette.surfaceMuted.color)
                            .foregroundStyle(palette.text.color)
                            .overlay(
                                RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                                    .stroke(palette.border.color, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                        }
                        .buttonStyle(.plain)
                        .disabled(session.isBusy)
                        .accessibilityIdentifier("cipharx.passkeyUnlockButton")
                    }

                    Button {
                        let candidate = masterPasswordInput
                        masterPasswordInput = ""
                        Task { await session.configureMasterPassword(candidate) }
                    } label: {
                        Label("Initialize New Vault Password", systemImage: "key.fill")
                            .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                    }
                    .buttonStyle(.borderless)
                    .foregroundStyle(palette.primary.color)
                    .disabled(session.isBusy || masterPasswordInput.isEmpty)
                    .accessibilityIdentifier("cipharx.setupPasswordButton")
                }
                .padding(CipharxTokens.Metrics.spacingUnit * 4)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg))

                // Link from another device via single-use Private Base invite
                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                    Text("Link Existing Device")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(palette.text.color)
                    TextField("Paste device invite token", text: $inviteInput)
                        .textFieldStyle(.plain)
                        .autocorrectionDisabled(true)
                        .padding(CipharxTokens.Metrics.spacingUnit * 2.5)
                        .background(palette.surfaceWell.color)
                        .foregroundStyle(palette.text.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                                .stroke(palette.borderControl.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                        .accessibilityIdentifier("cipharx.joinInviteField")

                    Button {
                        let token = inviteInput
                        inviteInput = ""
                        Task { await session.joinWithDeviceInvite(token) }
                    } label: {
                        Label("Join Vault", systemImage: "link.badge.plus")
                            .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                            .background(palette.surfaceMuted.color)
                            .foregroundStyle(palette.text.color)
                            .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                    }
                    .buttonStyle(.plain)
                    .disabled(session.isBusy || inviteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityIdentifier("cipharx.joinInviteButton")
                }
                .padding(CipharxTokens.Metrics.spacingUnit * 4)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg))

                bannerSection
                diagnosticsFooter
            }
            .padding(CipharxTokens.Metrics.spacingUnit * 4)
        }
        .accessibilityIdentifier("cipharx.lockScreen")
    }

    // MARK: - Unlocked Workspace

    private var unlockedWorkspaceView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 4) {
                HStack(spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                    CipharxStatusBadge(
                        systemImage: "lock.open.fill",
                        text: "Unlocked",
                        tone: .success,
                        palette: palette
                    )
                    CipharxStatusBadge(
                        systemImage: "key.radiowaves.forward.fill",
                        text: "AutoFill Ready",
                        tone: .accent,
                        palette: palette
                    )
                    if let sync = session.syncStatus {
                        CipharxStatusBadge(
                            systemImage: sync.isStuck ? "exclamationmark.triangle.fill" : "checkmark.icloud.fill",
                            text: sync.isStuck ? "Sync Attention" : "\(sync.connectedPeers) Peer(s)",
                            tone: sync.isStuck ? .danger : .neutral,
                            palette: palette
                        )
                    }
                }

                // Full-vault search bar
                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                    Text("Search Vault Items")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(palette.text.color)

                    HStack(spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                        TextField("Search title, username, domain, or tag", text: $session.searchQuery)
                            .textFieldStyle(.plain)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled(true)
                            .padding(CipharxTokens.Metrics.spacingUnit * 2.5)
                            .background(palette.surfaceWell.color)
                            .foregroundStyle(palette.text.color)
                            .overlay(
                                RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                                    .stroke(palette.borderControl.color, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                            .accessibilityIdentifier("cipharx.searchField")
                            .onSubmit {
                                Task { await session.searchByDomainOrURI() }
                            }

                        Button {
                            Task { await session.searchByDomainOrURI() }
                        } label: {
                            Label("Search", systemImage: "magnifyingglass")
                                .padding(.horizontal, CipharxTokens.Metrics.spacingUnit * 3)
                                .frame(minHeight: CipharxTokens.Metrics.touchTargetMin)
                                .background(palette.primary.color)
                                .foregroundStyle(palette.primaryFg.color)
                                .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                        }
                        .buttonStyle(.plain)
                        .disabled(session.isBusy)
                        .accessibilityIdentifier("cipharx.searchButton")
                    }
                }
                .padding(CipharxTokens.Metrics.spacingUnit * 4)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg))

                bannerSection

                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                    HStack {
                        Text(session.searchQuery.isEmpty ? "Vault Items (\(session.candidates.count))" : "Matching Items (\(session.candidates.count))")
                            .font(.headline)
                            .foregroundStyle(palette.text.color)
                        Spacer()
                        Button {
                            Task { await session.syncAutoFillIdentities() }
                        } label: {
                            Label("Sync AutoFill", systemImage: "arrow.triangle.2.circlepath")
                                .font(.caption.weight(.semibold))
                        }
                        .foregroundStyle(palette.primary.color)
                        .accessibilityIdentifier("cipharx.syncAutoFillButton")
                    }

                    if !session.candidates.isEmpty {
                        ForEach(session.candidates) { candidate in
                            candidateRow(candidate)
                        }
                    } else {
                        Text("No vault items yet. Tap + to create your first login or secure note.")
                            .font(.subheadline)
                            .foregroundStyle(palette.textMuted.color)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("cipharx.credentialList")

                if let selected = session.selectedCandidate {
                    detailCard(for: selected)
                }

                diagnosticsFooter
            }
            .padding(CipharxTokens.Metrics.spacingUnit * 4)
        }
        .accessibilityIdentifier("cipharx.vaultWorkspace")
    }

    private func candidateRow(_ candidate: CredentialCandidate) -> some View {
        let isSelected = session.selectedCandidateId == candidate.itemId
        return Button {
            session.selectedCandidateId = candidate.itemId
            session.clearTransientSecrets()
        } label: {
            HStack(spacing: CipharxTokens.Metrics.spacingUnit * 3) {
                Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                    .foregroundStyle(palette.primary.color)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit) {
                    Text(candidate.title)
                        .font(.body.weight(.semibold))
                        .foregroundStyle(palette.text.color)
                        .multilineTextAlignment(.leading)

                    if let username = candidate.username, !username.isEmpty {
                        Text(username)
                            .font(.subheadline)
                            .foregroundStyle(palette.textMuted.color)
                            .multilineTextAlignment(.leading)
                    }
                }

                Spacer()

                if candidate.hasTotp {
                    CipharxStatusBadge(
                        systemImage: "clock.fill",
                        text: "TOTP",
                        tone: .neutral,
                        palette: palette
                    )
                }
            }
            .padding(CipharxTokens.Metrics.spacingUnit * 3)
            .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.rowH, alignment: .leading)
            .background(isSelected ? palette.primarySoft.color : palette.surface.color)
            .overlay(
                RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd)
                    .stroke(isSelected ? palette.primary.color : palette.border.color, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("cipharx.candidateRow.\(candidate.itemId)")
    }

    private func detailCard(for candidate: CredentialCandidate) -> some View {
        VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 3) {
            HStack {
                Text(candidate.title)
                    .font(.headline)
                    .foregroundStyle(palette.text.color)
                Spacer()
                Button {
                    Task {
                        if let draft = await session.loadItemDraft(itemId: candidate.itemId) {
                            editorDraft = draft
                            showEditorSheet = true
                        }
                    }
                } label: {
                    Label("Edit", systemImage: "pencil")
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(palette.primary.color)
                .accessibilityIdentifier("cipharx.editItemButton")

                Button(role: .destructive) {
                    Task { await session.deleteItem(itemId: candidate.itemId, permanent: false) }
                } label: {
                    Label("Trash", systemImage: "trash")
                        .font(.caption.weight(.semibold))
                }
                .foregroundStyle(palette.danger.color)
                .accessibilityIdentifier("cipharx.deleteItemButton")
            }

            if let domain = candidate.primaryDomain {
                Label(domain, systemImage: "globe")
                    .font(.subheadline)
                    .foregroundStyle(palette.textMuted.color)
            }

            if let revealed = session.revealedSecret, revealed.itemId == candidate.itemId {
                if let username = revealed.username, !username.isEmpty {
                    HStack {
                        VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit) {
                            Text("Username")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(palette.textMuted.color)
                            Text(username)
                                .font(.body)
                                .foregroundStyle(palette.text.color)
                                .textSelection(.enabled)
                        }
                        Spacer()
                        Button {
                            session.copyConcealedSecret(username, label: "Username")
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .frame(minWidth: CipharxTokens.Metrics.touchTargetMin, minHeight: CipharxTokens.Metrics.touchTargetMin)
                        }
                        .accessibilityLabel("Copy username")
                    }
                }

                if let password = revealed.password {
                    VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                        Text("Password")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(palette.textMuted.color)

                        Text(session.isPasswordVisible ? password : "••••••••••••")
                            .font(.body.monospaced())
                            .foregroundStyle(palette.secretAlpha.color)
                            .textSelection(.enabled)

                        HStack(spacing: CipharxTokens.Metrics.spacingUnit * 2) {
                            Button {
                                session.isPasswordVisible.toggle()
                            } label: {
                                Label(
                                    session.isPasswordVisible ? "Conceal" : "Reveal",
                                    systemImage: session.isPasswordVisible ? "eye.slash" : "eye"
                                )
                                .frame(minHeight: CipharxTokens.Metrics.touchTargetMin)
                            }
                            .accessibilityIdentifier("cipharx.revealPasswordButton")

                            Button {
                                session.copyConcealedSecret(password, label: "Password")
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                                    .frame(minHeight: CipharxTokens.Metrics.touchTargetMin)
                            }
                            .accessibilityIdentifier("cipharx.copyPasswordButton")
                        }
                        .foregroundStyle(palette.primary.color)
                    }
                }

                if let totp = session.activeTotp {
                    HStack {
                        VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit) {
                            Text("One-Time Code")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(palette.textMuted.color)
                            Text(totp.code)
                                .font(.title3.monospaced().weight(.semibold))
                                .foregroundStyle(totp.remainingSecs <= 5 ? palette.totpUrgent.color : palette.secretDigit.color)
                        }
                        Spacer()
                        CipharxStatusBadge(
                            systemImage: "clock.fill",
                            text: "\(totp.remainingSecs)s",
                            tone: totp.remainingSecs <= 5 ? .danger : .neutral,
                            palette: palette
                        )
                        Button {
                            Task { await session.refreshSelectedTotp() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .frame(minWidth: CipharxTokens.Metrics.touchTargetMin, minHeight: CipharxTokens.Metrics.touchTargetMin)
                        }
                        .accessibilityLabel("Refresh one-time code")
                        Button {
                            session.copyConcealedSecret(totp.code, label: "TOTP code")
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .frame(
                                    minWidth: CipharxTokens.Metrics.touchTargetMin,
                                    minHeight: CipharxTokens.Metrics.touchTargetMin
                                )
                        }
                        .accessibilityLabel("Copy one-time code")
                    }
                }
            } else {
                Button {
                    Task { await session.revealSelectedCredential() }
                } label: {
                    Label("Load Credential Details", systemImage: "eye.fill")
                        .frame(maxWidth: .infinity, minHeight: CipharxTokens.Metrics.touchTargetMin)
                        .background(palette.primary.color)
                        .foregroundStyle(palette.primaryFg.color)
                        .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusMd))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("cipharx.loadDetailButton")
            }
        }
        .padding(CipharxTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: CipharxTokens.Metrics.radiusLg))
        .accessibilityIdentifier("cipharx.credentialDetail")
    }

    @ViewBuilder
    private var bannerSection: some View {
        if let errorMessage = session.errorMessage {
            CipharxStatusBadge(
                systemImage: "exclamationmark.triangle.fill",
                text: errorMessage,
                tone: .danger,
                palette: palette
            )
            .accessibilityIdentifier("cipharx.errorBanner")
        } else if let statusMessage = session.statusMessage {
            CipharxStatusBadge(
                systemImage: "checkmark.circle.fill",
                text: statusMessage,
                tone: .success,
                palette: palette
            )
            .accessibilityIdentifier("cipharx.statusBanner")
        }
    }

    private var diagnosticsFooter: some View {
        VStack(alignment: .leading, spacing: CipharxTokens.Metrics.spacingUnit) {
            Text("Private Base Client • Region: \(session.clientConfig.region) • FFI v\(session.ffiVersion)")
                .font(.caption)
                .foregroundStyle(palette.textMuted.color)
            Text("App Group: \(session.appGroupConfig.appGroupIdentifier)")
                .font(.caption2)
                .foregroundStyle(palette.textMuted.color)
        }
        .padding(.top, CipharxTokens.Metrics.spacingUnit * 2)
        .accessibilityIdentifier("cipharx.diagnosticsFooter")
    }

    private func submitMasterPasswordUnlock() {
        let secret = masterPasswordInput
        masterPasswordInput = ""
        Task { await session.unlockWithPassword(secret) }
    }
}

// MARK: - Item Create / Edit Sheet

private struct ItemEditorSheet: View {
    @Binding var draft: VaultItemDraft
    let palette: CipharxPalette
    let onGeneratePassword: (UInt32, Bool) async -> String?
    let onSave: (VaultItemDraft) async -> Void
    let onCancel: () -> Void

    @State private var urlText = ""
    @State private var tagsText = ""
    @State private var includeSymbols = true
    @State private var passwordLength: Double = 24

    var body: some View {
        NavigationStack {
            Form {
                Section("Item") {
                    Picker("Type", selection: $draft.itemType) {
                        Text("Login").tag("login")
                        Text("Secure Note").tag("secure_note")
                    }
                    TextField("Title", text: $draft.title)
                        .accessibilityIdentifier("cipharx.editorTitleField")
                    Toggle("Favorite", isOn: $draft.favorite)
                }

                if draft.itemType == "login" {
                    Section("Credentials") {
                        TextField("Username / Email", text: Binding(
                            get: { draft.username ?? "" },
                            set: { draft.username = $0.isEmpty ? nil : $0 }
                        ))
                        .autocorrectionDisabled(true)
                        .accessibilityIdentifier("cipharx.editorUsernameField")

                        SecureField("Password", text: Binding(
                            get: { draft.password ?? "" },
                            set: { draft.password = $0.isEmpty ? nil : $0 }
                        ))
                        .accessibilityIdentifier("cipharx.editorPasswordField")

                        HStack {
                            Text("Length: \(Int(passwordLength))")
                            Slider(value: $passwordLength, in: 12...48, step: 1)
                        }
                        Toggle("Include Symbols", isOn: $includeSymbols)
                        Button {
                            Task {
                                if let pw = await onGeneratePassword(UInt32(passwordLength), includeSymbols) {
                                    draft.password = pw
                                }
                            }
                        } label: {
                            Label("Generate Strong Password", systemImage: "wand.and.stars")
                        }
                        .accessibilityIdentifier("cipharx.generatePasswordButton")

                        TextField("Website URL (https://...)", text: $urlText)
                            .autocorrectionDisabled(true)
                            .accessibilityIdentifier("cipharx.editorUrlField")

                        TextField("TOTP otpauth:// URI or Base32 secret", text: Binding(
                            get: { draft.totpUri ?? "" },
                            set: { draft.totpUri = $0.isEmpty ? nil : $0 }
                        ))
                        .autocorrectionDisabled(true)
                        .accessibilityIdentifier("cipharx.editorTotpField")
                    }
                }

                Section("Notes & Tags") {
                    TextEditor(text: Binding(
                        get: { draft.notes ?? "" },
                        set: { draft.notes = $0.isEmpty ? nil : $0 }
                    ))
                    .frame(minHeight: 88)
                    .accessibilityIdentifier("cipharx.editorNotesField")

                    TextField("Tags (comma-separated)", text: $tagsText)
                        .autocorrectionDisabled(true)
                }
            }
            .navigationTitle(draft.itemId == nil ? "New Item" : "Edit Item")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        var updated = draft
                        updated.urls = urlText
                            .split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        updated.tags = tagsText
                            .split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        Task { await onSave(updated) }
                    }
                    .disabled(draft.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityIdentifier("cipharx.editorSaveButton")
                }
            }
            .onAppear {
                urlText = draft.urls.joined(separator: ", ")
                tagsText = draft.tags.joined(separator: ", ")
            }
        }
        .tint(palette.primary.color)
    }
}

// MARK: - Security Settings Sheet

private struct SecuritySettingsSheet: View {
    @ObservedObject var session: AppSessionModel
    let palette: CipharxPalette
    let onDismiss: () -> Void

    @State private var currentPassword = ""
    @State private var newPassword = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Biometric Unlock") {
                    SecureField("Current master password", text: $currentPassword)
                    if session.isBiometricAvailable {
                        Button("Enable Biometric Unlock") {
                            let pw = currentPassword
                            currentPassword = ""
                            Task { await session.enrollBiometric(currentPassword: pw) }
                        }
                        .disabled(currentPassword.isEmpty || session.isBusy)

                        Button("Remove Biometric Unlock", role: .destructive) {
                            Task { await session.removeBiometric() }
                        }
                        .disabled(session.isBusy)
                    } else {
                        Text("Biometrics are unavailable on this device.")
                            .foregroundStyle(palette.textMuted.color)
                    }
                }

                Section("Passkey PRF Unlock") {
                    if session.supportsPasskeyPrf {
                        Button("Enroll Apple Passkey (PRF)") {
                            let pw = currentPassword
                            currentPassword = ""
                            Task { await session.enrollPasskeyPrf(currentPassword: pw) }
                        }
                        .disabled(session.isBusy)
                    } else {
                        Text("Passkey PRF is unavailable on this device.")
                            .foregroundStyle(palette.textMuted.color)
                    }
                }

                Section("Change Master Password") {
                    SecureField("New master password", text: $newPassword)
                    Button("Update Master Password") {
                        let cur = currentPassword
                        let nxt = newPassword
                        currentPassword = ""
                        newPassword = ""
                        Task { await session.changeMasterPassword(currentPassword: cur, newPassword: nxt) }
                    }
                    .disabled(currentPassword.isEmpty || newPassword.isEmpty || session.isBusy)
                }
            }
            .navigationTitle("Security")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done", action: onDismiss)
                }
            }
        }
        .tint(palette.primary.color)
    }
}

// MARK: - Sync & Device Linking Sheet

private struct SyncAndLinkingSheet: View {
    @ObservedObject var session: AppSessionModel
    let palette: CipharxPalette
    let onDismiss: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section("Private Base Sync") {
                    if let sync = session.syncStatus {
                        LabeledContent("Connected Peers", value: "\(sync.connectedPeers)")
                        LabeledContent("Fully Synced", value: sync.fullySynced ? "Yes" : "In Progress")
                        LabeledContent("Parked Changes", value: "\(sync.parkedChanges)")
                        LabeledContent("Active Conditions", value: "\(sync.activeConditions)")
                    } else {
                        Text("Sync status unavailable while locked.")
                            .foregroundStyle(palette.textMuted.color)
                    }
                    LabeledContent("Parked While Locked", value: "\(session.parkedBatchCount)")

                    Button {
                        Task { await session.runBoundedSync(maxMs: 25_000) }
                    } label: {
                        Label("Run Bounded Sync Now", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(session.isBusy)
                }

                Section("Link Another Device") {
                    Button {
                        Task { await session.createDeviceInvite() }
                    } label: {
                        Label("Create Single-Use Device Invite", systemImage: "qrcode")
                    }
                    .disabled(session.isBusy || session.isLocked)

                    if let invite = session.pendingDeviceInvite {
                        Text(invite)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        Button("Copy Invite (Concealed)") {
                            session.copyConcealedSecret(invite, label: "Device invite")
                        }
                    }
                }
            }
            .navigationTitle("Sync & Devices")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done", action: onDismiss)
                }
            }
        }
        .tint(palette.primary.color)
    }
}
