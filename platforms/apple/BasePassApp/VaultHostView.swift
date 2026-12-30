// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassShared
import BasePassTokens
import SwiftUI

/// Multiplatform iOS 17+ / macOS 14+ host workspace styled strictly with canonical Faience
/// `BasePassTokens` (Dark Ink / Obsidian Ink / Bone / Faience turquoise) and accessible Dynamic Type.
public struct VaultHostView: View {
    @ObservedObject var session: AppSessionModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @State private var masterPasswordInput = ""

    public init(session: AppSessionModel) {
        self.session = session
    }

    private var palette: BasePassPalette {
        BasePassAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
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
            .navigationTitle("BasePass")
            .toolbar {
                if !session.isLocked {
                    ToolbarItem(placement: .automatic) {
                        Button {
                            Task { await session.lockVault() }
                        } label: {
                            Label("Lock", systemImage: "lock.fill")
                        }
                        .accessibilityIdentifier("basepass.lockButton")
                    }
                }
            }
        }
        .tint(palette.primary.color)
    }

    // MARK: - Lock Screen

    private var lockView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 5) {
                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                    HStack(spacing: BasePassTokens.Metrics.spacingUnit * 3) {
                        Image(systemName: "lock.shield.fill")
                            .font(.title)
                            .foregroundStyle(palette.primary.color)
                            .accessibilityHidden(true)
                        Text("BasePass Vault")
                            .font(.title2.weight(.semibold))
                            .foregroundStyle(palette.text.color)
                    }

                    Text("Encrypted end-to-end on Private Base. Authenticate to unlock credentials and passkeys.")
                        .font(.body)
                        .foregroundStyle(palette.textMuted.color)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                        BasePassStatusBadge(
                            systemImage: "lock.fill",
                            text: "Locked",
                            tone: .neutral,
                            palette: palette
                        )
                        BasePassStatusBadge(
                            systemImage: "checkmark.shield.fill",
                            text: "Post-Quantum Ready",
                            tone: .accent,
                            palette: palette
                        )
                    }
                }

                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 3) {
                    Text("Master Password")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(palette.text.color)

                    SecureField("Enter master password", text: $masterPasswordInput)
                        .textFieldStyle(.plain)
                        .padding(BasePassTokens.Metrics.spacingUnit * 3)
                        .background(palette.surfaceWell.color)
                        .foregroundStyle(palette.text.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                                .stroke(palette.borderControl.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                        .accessibilityIdentifier("basepass.masterPasswordField")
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
                        .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                        .background(palette.primary.color)
                        .foregroundStyle(palette.primaryFg.color)
                        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                    }
                    .buttonStyle(.plain)
                    .disabled(session.isBusy || masterPasswordInput.isEmpty)
                    .accessibilityIdentifier("basepass.unlockButton")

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
                            .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                            .background(palette.surfaceMuted.color)
                            .foregroundStyle(palette.text.color)
                            .overlay(
                                RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                                    .stroke(palette.border.color, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                        }
                        .buttonStyle(.plain)
                        .disabled(session.isBusy)
                        .accessibilityIdentifier("basepass.biometricUnlockButton")
                    }

                    Button {
                        let candidate = masterPasswordInput
                        masterPasswordInput = ""
                        Task { await session.configureMasterPassword(candidate) }
                    } label: {
                        Label("Initialize New Vault Password", systemImage: "key.fill")
                            .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                    }
                    .buttonStyle(.borderless)
                    .foregroundStyle(palette.primary.color)
                    .disabled(session.isBusy || masterPasswordInput.isEmpty)
                    .accessibilityIdentifier("basepass.setupPasswordButton")
                }
                .padding(BasePassTokens.Metrics.spacingUnit * 4)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))

                bannerSection
                diagnosticsFooter
            }
            .padding(BasePassTokens.Metrics.spacingUnit * 4)
        }
        .accessibilityIdentifier("basepass.lockScreen")
    }

    // MARK: - Unlocked Workspace

    private var unlockedWorkspaceView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 4) {
                HStack(spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                    BasePassStatusBadge(
                        systemImage: "lock.open.fill",
                        text: "Unlocked",
                        tone: .success,
                        palette: palette
                    )
                    BasePassStatusBadge(
                        systemImage: "key.radiowaves.forward.fill",
                        text: "AutoFill Ready",
                        tone: .accent,
                        palette: palette
                    )
                }

                // Domain / URI lookup bar
                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                    Text("Find Credentials by Domain or URL")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(palette.text.color)

                    HStack(spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                        TextField("example.com", text: $session.searchQuery)
                            .textFieldStyle(.plain)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            #endif
                            .autocorrectionDisabled(true)
                            .padding(BasePassTokens.Metrics.spacingUnit * 2.5)
                            .background(palette.surfaceWell.color)
                            .foregroundStyle(palette.text.color)
                            .overlay(
                                RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                                    .stroke(palette.borderControl.color, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                            .accessibilityIdentifier("basepass.searchField")
                            .onSubmit {
                                Task { await session.searchByDomainOrURI() }
                            }

                        Button {
                            Task { await session.searchByDomainOrURI() }
                        } label: {
                            Label("Lookup", systemImage: "magnifyingglass")
                                .padding(.horizontal, BasePassTokens.Metrics.spacingUnit * 3)
                                .frame(minHeight: BasePassTokens.Metrics.touchTargetMin)
                                .background(palette.primary.color)
                                .foregroundStyle(palette.primaryFg.color)
                                .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                        }
                        .buttonStyle(.plain)
                        .disabled(session.isBusy)
                        .accessibilityIdentifier("basepass.searchButton")
                    }
                }
                .padding(BasePassTokens.Metrics.spacingUnit * 4)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))

                bannerSection

                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                    if !session.candidates.isEmpty {
                        HStack {
                            Text("Matching Items")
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
                            .accessibilityIdentifier("basepass.syncAutoFillButton")
                        }

                        ForEach(session.candidates) { candidate in
                            candidateRow(candidate)
                        }
                    } else {
                        Text("Enter a domain or URL above to search matching credentials.")
                            .font(.subheadline)
                            .foregroundStyle(palette.textMuted.color)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("basepass.credentialList")

                if let selected = session.selectedCandidate {
                    detailCard(for: selected)
                }

                diagnosticsFooter
            }
            .padding(BasePassTokens.Metrics.spacingUnit * 4)
        }
        .accessibilityIdentifier("basepass.vaultWorkspace")
    }

    private func candidateRow(_ candidate: CredentialCandidate) -> some View {
        let isSelected = session.selectedCandidateId == candidate.itemId
        return Button {
            session.selectedCandidateId = candidate.itemId
            session.clearTransientSecrets()
        } label: {
            HStack(spacing: BasePassTokens.Metrics.spacingUnit * 3) {
                Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                    .foregroundStyle(palette.primary.color)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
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
                    BasePassStatusBadge(
                        systemImage: "clock.fill",
                        text: "TOTP",
                        tone: .neutral,
                        palette: palette
                    )
                }
            }
            .padding(BasePassTokens.Metrics.spacingUnit * 3)
            .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.rowH, alignment: .leading)
            .background(isSelected ? palette.primarySoft.color : palette.surface.color)
            .overlay(
                RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                    .stroke(isSelected ? palette.primary.color : palette.border.color, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("basepass.candidateRow.\(candidate.itemId)")
    }

    private func detailCard(for candidate: CredentialCandidate) -> some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 3) {
            Text(candidate.title)
                .font(.headline)
                .foregroundStyle(palette.text.color)

            if let domain = candidate.primaryDomain {
                Label(domain, systemImage: "globe")
                    .font(.subheadline)
                    .foregroundStyle(palette.textMuted.color)
            }

            if let revealed = session.revealedSecret, revealed.itemId == candidate.itemId {
                if let password = revealed.password {
                    VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                        Text("Password")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(palette.textMuted.color)

                        Text(session.isPasswordVisible ? password : "••••••••••••")
                            .font(.body.monospaced())
                            .foregroundStyle(palette.secretAlpha.color)
                            .textSelection(.enabled)

                        HStack(spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                            Button {
                                session.isPasswordVisible.toggle()
                            } label: {
                                Label(
                                    session.isPasswordVisible ? "Conceal" : "Reveal",
                                    systemImage: session.isPasswordVisible ? "eye.slash" : "eye"
                                )
                                .frame(minHeight: BasePassTokens.Metrics.touchTargetMin)
                            }
                            .accessibilityIdentifier("basepass.revealPasswordButton")

                            Button {
                                session.copyConcealedSecret(password, label: "Password")
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                                    .frame(minHeight: BasePassTokens.Metrics.touchTargetMin)
                            }
                            .accessibilityIdentifier("basepass.copyPasswordButton")
                        }
                        .foregroundStyle(palette.primary.color)
                    }
                }

                if let totp = session.activeTotp {
                    HStack {
                        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
                            Text("One-Time Code")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(palette.textMuted.color)
                            Text(totp.code)
                                .font(.title3.monospaced().weight(.semibold))
                                .foregroundStyle(totp.remainingSecs <= 5 ? palette.totpUrgent.color : palette.secretDigit.color)
                        }
                        Spacer()
                        BasePassStatusBadge(
                            systemImage: "clock.fill",
                            text: "\(totp.remainingSecs)s",
                            tone: totp.remainingSecs <= 5 ? .danger : .neutral,
                            palette: palette
                        )
                        Button {
                            session.copyConcealedSecret(totp.code, label: "TOTP code")
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .frame(
                                    minWidth: BasePassTokens.Metrics.touchTargetMin,
                                    minHeight: BasePassTokens.Metrics.touchTargetMin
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
                        .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                        .background(palette.primary.color)
                        .foregroundStyle(palette.primaryFg.color)
                        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("basepass.loadDetailButton")
            }
        }
        .padding(BasePassTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))
        .accessibilityIdentifier("basepass.credentialDetail")
    }

    @ViewBuilder
    private var bannerSection: some View {
        if let errorMessage = session.errorMessage {
            BasePassStatusBadge(
                systemImage: "exclamationmark.triangle.fill",
                text: errorMessage,
                tone: .danger,
                palette: palette
            )
            .accessibilityIdentifier("basepass.errorBanner")
        } else if let statusMessage = session.statusMessage {
            BasePassStatusBadge(
                systemImage: "checkmark.circle.fill",
                text: statusMessage,
                tone: .success,
                palette: palette
            )
            .accessibilityIdentifier("basepass.statusBanner")
        }
    }

    private var diagnosticsFooter: some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
            Text("Private Base Client • Region: \(session.clientConfig.region) • FFI v\(session.ffiVersion)")
                .font(.caption)
                .foregroundStyle(palette.textMuted.color)
            Text("App Group: \(session.appGroupConfig.appGroupIdentifier)")
                .font(.caption2)
                .foregroundStyle(palette.textMuted.color)
        }
        .padding(.top, BasePassTokens.Metrics.spacingUnit * 2)
        .accessibilityIdentifier("basepass.diagnosticsFooter")
    }

    private func submitMasterPasswordUnlock() {
        let secret = masterPasswordInput
        masterPasswordInput = ""
        Task { await session.unlockWithPassword(secret) }
    }
}
