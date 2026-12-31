// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphShared
import ArxiphTokens
import SwiftUI

/// Full-bleed privacy shield presented whenever `ArxiphApp` resigns active status or enters the
/// app switcher / background so cached snapshots never expose vault titles, usernames, or secrets.
public struct PrivacyShieldOverlay: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    public init() {}

    private var palette: ArxiphPalette {
        ArxiphAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    public var body: some View {
        ZStack {
            palette.bg.color.ignoresSafeArea()

            VStack(spacing: ArxiphTokens.Metrics.spacingUnit * 4) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 48, weight: .semibold))
                    .foregroundStyle(palette.primary.color)
                    .accessibilityHidden(true)

                Text("Arxiph Protected")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(palette.text.color)

                ArxiphStatusBadge(
                    systemImage: "eye.slash.fill",
                    text: "Vault Hidden While Inactive",
                    tone: .neutral,
                    palette: palette
                )
            }
            .padding(ArxiphTokens.Metrics.spacingUnit * 6)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Arxiph privacy shield active. Vault contents are hidden.")
        .accessibilityIdentifier("arxiph.privacyShield")
    }
}
