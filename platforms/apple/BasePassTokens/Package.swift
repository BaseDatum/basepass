// swift-tools-version: 5.9
// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import PackageDescription

let package = Package(
    name: "BasePassTokens",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "BasePassTokens",
            targets: ["BasePassTokens"]
        ),
    ],
    targets: [
        .target(
            name: "BasePassTokens",
            path: ".",
            exclude: ["Package.swift"],
            sources: ["BasePassTokens.swift"]
        ),
    ]
)
