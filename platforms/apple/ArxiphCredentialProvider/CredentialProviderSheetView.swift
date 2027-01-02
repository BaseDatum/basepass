// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphShared
import ArxiphTokens
import SwiftUI

@MainActor
final class CredentialProviderViewModel: ObservableObject {
    enum Mode: Equatable {
        case credentialPicker
        case unlockForRequest
        case passkeyRegistration(relyingParty: String, userName: String)
        case savePassword(service: String, userName: String)
        case configuration(appGroup: String, keychainGroupConfigured: Bool)
    }

    @Published var mode: Mode = .credentialPicker
    @Published var serviceSummary = "Arxiph AutoFill"
    @Published var isLocked = true
    @Published var isBusy = false
    @Published var isBiometricAvailable = false
    @Published var canQueueLockedSave = false
    @Published var candidates: [CredentialCandidate] = []
    @Published var errorMessage: String?
}

struct CredentialProviderSheetView: View {
    @ObservedObject var viewModel: CredentialProviderViewModel
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @State private var passwordInput = ""

    let onUnlockWithPassword: (String) -> Void
    let onUnlockWithBiometric: () -> Void
    let onSelectCandidate: (CredentialCandidate) -> Void
    let onConfirmPasskeyRegistration: () -> Void
    let onConfirmSavePassword: () -> Void
    let onQueueLockedSavePassword: () -> Void
    let onCompleteConfiguration: () -> Void
    let onCancel: () -> Void

    private var palette: ArxiphPalette {
        ArxiphAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                palette.bg.color.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 4) {
                        headerCard

                        if let errorMessage = viewModel.errorMessage {
                            ArxiphStatusBadge(
                                systemImage: "exclamationmark.triangle.fill",
                                text: errorMessage,
                                tone: .danger,
                                palette: palette
                            )
                        }

                        switch viewModel.mode {
                        case let .configuration(appGroup, keychainConfigured):
                            configurationSection(
                                appGroup: appGroup,
                                keychainConfigured: keychainConfigured
                            )
                        default:
                            if viewModel.isLocked {
                                unlockSection
                            } else if case let .passkeyRegistration(rpId, userName) = viewModel.mode {
                                passkeyRegistrationSection(rpId: rpId, userName: userName)
                            } else if case let .savePassword(service, userName) = viewModel.mode {
                                savePasswordSection(service: service, userName: userName)
                            } else {
                                candidateListSection
                            }
                        }
                    }
                    .padding(ArxiphTokens.Metrics.spacingUnit * 4)
                }
            }
            .navigationTitle("Arxiph")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
        .tint(palette.primary.color)
    }

    private var headerCard: some View {
        HStack(spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
            Image(systemName: "lock.shield.fill")
                .font(.title2)
                .foregroundStyle(palette.primary.color)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit) {
                Text(viewModel.serviceSummary)
                    .font(.headline)
                    .foregroundStyle(palette.text.color)
                Text("Private Base Encrypted AutoFill")
                    .font(.caption)
                    .foregroundStyle(palette.textMuted.color)
            }
            Spacer()
        }
        .padding(ArxiphTokens.Metrics.spacingUnit * 3)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
    }

    private var unlockSection: some View {
        VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
            ArxiphStatusBadge(
                systemImage: "lock.fill",
                text: "Vault Locked",
                tone: .neutral,
                palette: palette
            )

            SecureField("Master password", text: $passwordInput)
                .textFieldStyle(.plain)
                .padding(ArxiphTokens.Metrics.spacingUnit * 3)
                .background(palette.surfaceWell.color)
                .foregroundStyle(palette.text.color)
                .overlay(
                    RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd)
                        .stroke(palette.borderControl.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
                .onSubmit {
                    submitPassword()
                }

            Button(action: submitPassword) {
                Label("Unlock and Continue", systemImage: "lock.open.fill")
                    .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isBusy || passwordInput.isEmpty)

            if viewModel.isBiometricAvailable {
                Button(action: onUnlockWithBiometric) {
                    Label("Use Face ID / Touch ID", systemImage: "faceid")
                        .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                        .background(palette.surfaceMuted.color)
                        .foregroundStyle(palette.text.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd)
                                .stroke(palette.border.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isBusy)
            }

            if case .savePassword = viewModel.mode, viewModel.canQueueLockedSave {
                Button(action: onQueueLockedSavePassword) {
                    Label("Save Encrypted Without Unlocking", systemImage: "lock.shield.fill")
                        .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                        .background(palette.surfaceMuted.color)
                        .foregroundStyle(palette.text.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd)
                                .stroke(palette.border.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
                }
                .buttonStyle(.plain)
                .disabled(viewModel.isBusy)
            }
        }
        .padding(ArxiphTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg))
    }

    private var candidateListSection: some View {
        VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 2) {
            if viewModel.candidates.isEmpty {
                VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 2) {
                    Label("No matching credentials", systemImage: "magnifyingglass")
                        .font(.headline)
                        .foregroundStyle(palette.text.color)
                    Text("No saved logins, TOTP codes, or passkeys matched this site in your Arxiph vault.")
                        .font(.subheadline)
                        .foregroundStyle(palette.textMuted.color)
                }
                .padding(ArxiphTokens.Metrics.spacingUnit * 4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg))
            } else {
                ForEach(viewModel.candidates) { candidate in
                    Button {
                        onSelectCandidate(candidate)
                    } label: {
                        HStack(spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
                            Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                                .foregroundStyle(palette.primary.color)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit) {
                                Text(candidate.title)
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(palette.text.color)
                                if let username = candidate.username, !username.isEmpty {
                                    Text(username)
                                        .font(.subheadline)
                                        .foregroundStyle(palette.textMuted.color)
                                }
                            }
                            Spacer()
                            if candidate.hasPasskey {
                                ArxiphStatusBadge(
                                    systemImage: "person.badge.key.fill",
                                    text: "Passkey",
                                    tone: .accent,
                                    palette: palette
                                )
                            } else if candidate.hasTotp {
                                ArxiphStatusBadge(
                                    systemImage: "clock.fill",
                                    text: "TOTP",
                                    tone: .neutral,
                                    palette: palette
                                )
                            }
                        }
                        .padding(ArxiphTokens.Metrics.spacingUnit * 3)
                        .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.rowH, alignment: .leading)
                        .background(palette.surface.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd)
                                .stroke(palette.border.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isBusy)
                }
            }
        }
    }

    private func passkeyRegistrationSection(rpId: String, userName: String) -> some View {
        VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
            ArxiphStatusBadge(
                systemImage: "checkmark.shield.fill",
                text: "Save Passkey to Arxiph",
                tone: .accent,
                palette: palette
            )

            VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit) {
                Text("Relying Party: \(rpId)")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(palette.text.color)
                Text("Account: \(userName)")
                    .font(.subheadline)
                    .foregroundStyle(palette.textMuted.color)
                Text("Prefers post-quantum ML-DSA when offered by the site, with classical WebAuthn fallback otherwise.")
                    .font(.caption)
                    .foregroundStyle(palette.textMuted.color)
            }

            Button(action: onConfirmPasskeyRegistration) {
                Label("Create and Save Passkey", systemImage: "person.badge.key.fill")
                    .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isBusy)
        }
        .padding(ArxiphTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg))
    }

    private func savePasswordSection(service: String, userName: String) -> some View {
        VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
            ArxiphStatusBadge(
                systemImage: "key.fill",
                text: "Save Password to Arxiph",
                tone: .accent,
                palette: palette
            )

            VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit) {
                Text("Website: \(service)")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(palette.text.color)
                Text(userName.isEmpty ? "No username" : "Account: \(userName)")
                    .font(.subheadline)
                    .foregroundStyle(palette.textMuted.color)
                Text("Encrypted with your vault's post-quantum key. A saved login for this account gets the new password; the old one stays in its password history.")
                    .font(.caption)
                    .foregroundStyle(palette.textMuted.color)
            }

            Button(action: onConfirmSavePassword) {
                Label("Save Password", systemImage: "square.and.arrow.down.fill")
                    .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isBusy)
        }
        .padding(ArxiphTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg))
    }

    private func configurationSection(appGroup: String, keychainConfigured: Bool) -> some View {
        VStack(alignment: .leading, spacing: ArxiphTokens.Metrics.spacingUnit * 3) {
            ArxiphStatusBadge(
                systemImage: "checkmark.circle.fill",
                text: "AutoFill Extension Enabled",
                tone: .success,
                palette: palette
            )
            Text("Arxiph provides encrypted passwords, one-time codes, and synced passkeys directly from your Private Base vault.")
                .font(.body)
                .foregroundStyle(palette.text.color)
            Text("Shared App Group: \(appGroup)")
                .font(.caption)
                .foregroundStyle(palette.textMuted.color)
            ArxiphStatusBadge(
                systemImage: keychainConfigured ? "key.fill" : "info.circle.fill",
                text: keychainConfigured ? "Shared Keychain Reader Active" : "Local Simulator Mode (Unsigned)",
                tone: keychainConfigured ? .success : .neutral,
                palette: palette
            )

            Button(action: onCompleteConfiguration) {
                Text("Done")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity, minHeight: ArxiphTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
        }
        .padding(ArxiphTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: ArxiphTokens.Metrics.radiusLg))
    }

    private func submitPassword() {
        let secret = passwordInput
        passwordInput = ""
        onUnlockWithPassword(secret)
    }
}
