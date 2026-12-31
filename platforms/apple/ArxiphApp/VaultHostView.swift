// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphShared
import ArxiphTokens
import SwiftUI

/// Minimal recovery/error screen shown ONLY if the embedded Rune UI surface (`arxiph-ios-host` /
/// `crates/arxiph-app`) fails to initialize or is unavailable on the current build target.
///
/// The Wave-5 SwiftUI stand-in vault UI was intentionally removed so iOS always ships the exact
/// same Rune Arxiph application (including Wave-13 first-run onboarding and full desktop feature
/// parity) as desktop.
public struct RuneHostErrorView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast

    private let reason: String

    public init(reason: String = "The Arxiph Rune rendering surface could not be initialized on this device.") {
        self.reason = reason
    }

    private var palette: ArxiphPalette {
        ArxiphAppearance.palette(colorScheme: colorScheme, contrast: colorSchemeContrast)
    }

    public var body: some View {
        ZStack {
            palette.bg.color.ignoresSafeArea()

            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 44, weight: .semibold))
                    .foregroundStyle(palette.primary.color)

                Text("Arxiph UI Unavailable")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(palette.text.color)

                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(palette.textMuted.color)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 320)
            }
            .padding(28)
            .background(palette.surface.color)
            .overlay(
                RoundedRectangle(cornerRadius: 16)
                    .stroke(palette.border.color, lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 16))
            .padding(24)
        }
        .accessibilityIdentifier("arxiph.rune.error")
    }
}
