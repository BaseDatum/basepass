// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassShared
import BasePassTokens
import SwiftUI

/// Full-bleed privacy shield presented whenever `BasePassApp` resigns active status or enters the
/// app switcher / background so cached snapshots never expose vault titles, usernames, or secrets.
public struct PrivacyShieldOverlay: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    public init() {}

    private var palette: BasePassPalette {
        BasePassAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    public var body: some View {
        ZStack {
            palette.bg.color.ignoresSafeArea()

            VStack(spacing: BasePassTokens.Metrics.spacingUnit * 4) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 48, weight: .semibold))
                    .foregroundStyle(palette.primary.color)
                    .accessibilityHidden(true)

                Text("BasePass Protected")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(palette.text.color)

                BasePassStatusBadge(
                    systemImage: "eye.slash.fill",
                    text: "Vault Hidden While Inactive",
                    tone: .neutral,
                    palette: palette
                )
            }
            .padding(BasePassTokens.Metrics.spacingUnit * 6)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("BasePass privacy shield active. Vault contents are hidden.")
        .accessibilityIdentifier("basepass.privacyShield")
    }
}
