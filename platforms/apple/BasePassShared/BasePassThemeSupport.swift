// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassTokens
import SwiftUI

/// SwiftUI appearance helper mapping system `ColorScheme` and `ColorSchemeContrast` onto the
/// canonical read-only `BasePassTokens` Faience palette (Dark Ink / Obsidian Ink / Bone / Faience).
public enum BasePassAppearance {
    public static func palette(
        colorScheme: ColorScheme,
        contrast: ColorSchemeContrast
    ) -> BasePassPalette {
        BasePassTokens.palette(
            dark: colorScheme == .dark,
            increasedContrast: contrast == .increased
        )
    }
}

/// Accessible icon + text status pill meeting WCAG 1.4.1 (never conveys status by color alone).
public struct BasePassStatusBadge: View {
    public enum Tone: Sendable {
        case neutral
        case accent
        case success
        case warning
        case danger
    }

    private let systemImage: String
    private let text: String
    private let tone: Tone
    private let palette: BasePassPalette

    public init(
        systemImage: String,
        text: String,
        tone: Tone = .neutral,
        palette: BasePassPalette
    ) {
        self.systemImage = systemImage
        self.text = text
        self.tone = tone
        self.palette = palette
    }

    public var body: some View {
        HStack(spacing: BasePassTokens.Metrics.spacingUnit * 1.5) {
            Image(systemName: systemImage)
                .font(.caption.weight(.semibold))
                .accessibilityHidden(true)
            Text(text)
                .font(.caption.weight(.medium))
                .lineLimit(2)
        }
        .padding(.horizontal, BasePassTokens.Metrics.spacingUnit * 2.5)
        .padding(.vertical, BasePassTokens.Metrics.spacingUnit * 1.25)
        .foregroundStyle(foregroundColor)
        .background(backgroundColor)
        .overlay(
            RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusSm)
                .stroke(borderColor, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: BasePassTokens.Metrics.radiusSm))
        .accessibilityElement(children: .combine)
    }

    private var foregroundColor: Color {
        switch tone {
        case .neutral: return palette.textMuted.color
        case .accent: return palette.primary.color
        case .success: return palette.success.color
        case .warning: return palette.warning.color
        case .danger: return palette.danger.color
        }
    }

    private var backgroundColor: Color {
        switch tone {
        case .neutral: return palette.surfaceWell.color
        case .accent: return palette.primarySoft.color
        case .success: return palette.successBg.color
        case .warning: return palette.warningBg.color
        case .danger: return palette.dangerBg.color
        }
    }

    private var borderColor: Color {
        switch tone {
        case .neutral: return palette.border.color
        case .accent: return palette.primary.color.opacity(0.4)
        case .success: return palette.success.color.opacity(0.4)
        case .warning: return palette.warning.color.opacity(0.4)
        case .danger: return palette.danger.color.opacity(0.4)
        }
    }
}
