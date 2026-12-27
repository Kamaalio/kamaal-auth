// swift-tools-version: 6.4
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ApproachableConcurrency"),
]

let package = Package(
    name: "KamaalAuth",
    defaultLocalization: "en",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "KamaalAuth", targets: ["KamaalAuth"]),
        .library(name: "KamaalAuthTestSupport", targets: ["KamaalAuthTestSupport"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Kamaalio/KamaalSwift", .upToNextMajor(from: "4.1.0")),
        .package(url: "https://github.com/apple/swift-http-types", .upToNextMajor(from: "1.9.0")),
        .package(url: "https://github.com/apple/swift-openapi-runtime", .upToNextMajor(from: "1.13.4")),
        .package(url: "https://github.com/pointfreeco/swift-snapshot-testing", .upToNextMajor(from: "1.19.7")),
    ],
    targets: [
        .target(
            name: "KamaalAuth",
            dependencies: [
                "KamaalAuthCore",
                "KamaalAuthClient",
                "KamaalAuthOpenAPI",
                "KamaalAuthUI",
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "KamaalAuthCore",
            dependencies: [
                .product(name: "KamaalUtils", package: "KamaalSwift"),
                .product(name: "KamaalLogger", package: "KamaalSwift"),
                .product(name: "KamaalExtensions", package: "KamaalSwift"),
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "KamaalAuthClient",
            dependencies: [
                .product(name: "KamaalLogger", package: "KamaalSwift"),
                .product(name: "KamaalExtensions", package: "KamaalSwift"),
                "KamaalAuthCore",
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "KamaalAuthOpenAPI",
            dependencies: [
                .product(name: "HTTPTypes", package: "swift-http-types"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "KamaalLogger", package: "KamaalSwift"),
                "KamaalAuthCore",
                "KamaalAuthClient",
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "KamaalAuthTestSupport",
            dependencies: [
                "KamaalAuthCore",
                "KamaalAuthClient",
            ],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "KamaalAuthUI",
            dependencies: [
                .product(name: "KamaalUI", package: "KamaalSwift"),
                .product(name: "KamaalPopUp", package: "KamaalSwift"),
                .product(name: "KamaalUtils", package: "KamaalSwift"),
                .product(name: "KamaalLogger", package: "KamaalSwift"),
                .product(name: "KamaalExtensions", package: "KamaalSwift"),
                "KamaalAuthCore",
                "KamaalAuthClient",
            ],
            resources: [.process("Localizable.xcstrings"), .process("PrivacyInfo.xcprivacy")],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "KamaalAuthCoreTests",
            dependencies: ["KamaalAuthCore", "KamaalAuthTestSupport"],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "KamaalAuthClientTests",
            dependencies: [
                "KamaalAuthClient",
                "KamaalAuthTestSupport",
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "KamaalAuthOpenAPITests",
            dependencies: [
                .product(name: "HTTPTypes", package: "swift-http-types"),
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                "KamaalAuthOpenAPI",
                "KamaalAuthTestSupport",
            ],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "KamaalAuthUIPrivacyTests",
            dependencies: ["KamaalAuthUI"],
        ),
        .testTarget(
            name: "KamaalAuthUITests",
            dependencies: [
                "KamaalAuthUI",
                "KamaalAuthTestSupport",
                .product(name: "SnapshotTesting", package: "swift-snapshot-testing"),
            ],
            exclude: ["__Snapshots__"],
            resources: [.process("Fixtures.xcassets")],
            swiftSettings: swiftSettings,
        ),
    ]
)
