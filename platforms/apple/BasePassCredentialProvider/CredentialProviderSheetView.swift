// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassShared
import BasePassTokens
import SwiftUI

@MainActor
final class CredentialProviderViewModel: ObservableObject {
    enum Mode: Equatable {
        case credentialPicker
        case unlockForRequest
        case passkeyRegistration(relyingParty: String, userName: String)
        case configuration(appGroup: String, keychainGroupConfigured: Bool)
    }

    @Published var mode: Mode = .credentialPicker
    @Published var serviceSummary = "BasePass AutoFill"
    @Published var isLocked = true
    @Published var isBusy = false
    @Published var isBiometricAvailable = false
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
    let onCompleteConfiguration: () -> Void
    let onCancel: () -> Void

    private var palette: BasePassPalette {
        BasePassAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                palette.bg.color.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 4) {
                        headerCard

                        if let errorMessage = viewModel.errorMessage {
                            BasePassStatusBadge(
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
                            } else {
                                candidateListSection
                            }
                        }
                    }
                    .padding(BasePassTokens.Metrics.spacingUnit * 4)
                }
            }
            .navigationTitle("BasePass")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
        .tint(palette.primary.color)
    }

    private var headerCard: some View {
        HStack(spacing: BasePassTokens.Metrics.spacingUnit * 3) {
            Image(systemName: "lock.shield.fill")
                .font(.title2)
                .foregroundStyle(palette.primary.color)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
                Text(viewModel.serviceSummary)
                    .font(.headline)
                    .foregroundStyle(palette.text.color)
                Text("Private Base Encrypted AutoFill")
                    .font(.caption)
                    .foregroundStyle(palette.textMuted.color)
            }
            Spacer()
        }
        .padding(BasePassTokens.Metrics.spacingUnit * 3)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
    }

    private var unlockSection: some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 3) {
            BasePassStatusBadge(
                systemImage: "lock.fill",
                text: "Vault Locked",
                tone: .neutral,
                palette: palette
            )

            SecureField("Master password", text: $passwordInput)
                .textFieldStyle(.plain)
                .padding(BasePassTokens.Metrics.spacingUnit * 3)
                .background(palette.surfaceWell.color)
                .foregroundStyle(palette.text.color)
                .overlay(
                    RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                        .stroke(palette.borderControl.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                .onSubmit {
                    submitPassword()
                }

            Button(action: submitPassword) {
                Label("Unlock and Continue", systemImage: "lock.open.fill")
                    .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isBusy || passwordInput.isEmpty)

            if viewModel.isBiometricAvailable {
                Button(action: onUnlockWithBiometric) {
                    Label("Use Face ID / Touch ID", systemImage: "faceid")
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
                .disabled(viewModel.isBusy)
            }
        }
        .padding(BasePassTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))
    }

    private var candidateListSection: some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
            if viewModel.candidates.isEmpty {
                VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 2) {
                    Label("No matching credentials", systemImage: "magnifyingglass")
                        .font(.headline)
                        .foregroundStyle(palette.text.color)
                    Text("No saved logins, TOTP codes, or passkeys matched this site in your BasePass vault.")
                        .font(.subheadline)
                        .foregroundStyle(palette.textMuted.color)
                }
                .padding(BasePassTokens.Metrics.spacingUnit * 4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(palette.surface.color)
                .overlay(
                    RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                        .stroke(palette.border.color, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))
            } else {
                ForEach(viewModel.candidates) { candidate in
                    Button {
                        onSelectCandidate(candidate)
                    } label: {
                        HStack(spacing: BasePassTokens.Metrics.spacingUnit * 3) {
                            Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                                .foregroundStyle(palette.primary.color)
                                .accessibilityHidden(true)

                            VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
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
                                BasePassStatusBadge(
                                    systemImage: "person.badge.key.fill",
                                    text: "Passkey",
                                    tone: .accent,
                                    palette: palette
                                )
                            } else if candidate.hasTotp {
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
                        .background(palette.surface.color)
                        .overlay(
                            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd)
                                .stroke(palette.border.color, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
                    }
                    .buttonStyle(.plain)
                    .disabled(viewModel.isBusy)
                }
            }
        }
    }

    private func passkeyRegistrationSection(rpId: String, userName: String) -> some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 3) {
            BasePassStatusBadge(
                systemImage: "checkmark.shield.fill",
                text: "Save Passkey to BasePass",
                tone: .accent,
                palette: palette
            )

            VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit) {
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
                    .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
            .disabled(viewModel.isBusy)
        }
        .padding(BasePassTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))
    }

    private func configurationSection(appGroup: String, keychainConfigured: Bool) -> some View {
        VStack(alignment: .leading, spacing: BasePassTokens.Metrics.spacingUnit * 3) {
            BasePassStatusBadge(
                systemImage: "checkmark.circle.fill",
                text: "AutoFill Extension Enabled",
                tone: .success,
                palette: palette
            )
            Text("BasePass provides encrypted passwords, one-time codes, and synced passkeys directly from your Private Base vault.")
                .font(.body)
                .foregroundStyle(palette.text.color)
            Text("Shared App Group: \(appGroup)")
                .font(.caption)
                .foregroundStyle(palette.textMuted.color)
            BasePassStatusBadge(
                systemImage: keychainConfigured ? "key.fill" : "info.circle.fill",
                text: keychainConfigured ? "Shared Keychain Reader Active" : "Local Simulator Mode (Unsigned)",
                tone: keychainConfigured ? .success : .neutral,
                palette: palette
            )

            Button(action: onCompleteConfiguration) {
                Text("Done")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity, minHeight: BasePassTokens.Metrics.touchTargetMin)
                    .background(palette.primary.color)
                    .foregroundStyle(palette.primaryFg.color)
                    .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusMd))
            }
            .buttonStyle(.plain)
        }
        .padding(BasePassTokens.Metrics.spacingUnit * 4)
        .background(palette.surface.color)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg)
                .stroke(palette.border.color, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusLg))
    }

    private func submitPassword() {
        let secret = passwordInput
        passwordInput = ""
        onUnlockWithPassword(secret)
    }
}
