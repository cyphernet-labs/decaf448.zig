// swift-tools-version: 6.0

import Foundation
import PackageDescription

private func hostTarget(env: [String: String]) -> String {
    if let explicit = env["DECAF448_ZIG_TARGET"], !explicit.isEmpty {
        return explicit
    }
    #if os(macOS)
    #if arch(arm64)
    return "aarch64-macos.14.0"
    #elseif arch(x86_64)
    return "x86_64-macos.14.0"
    #else
    return ""
    #endif
    #else
    return ""
    #endif
}

private func fnv1a64Hex(_ s: String) -> String {
    var hash: UInt64 = 0xcbf2_9ce4_8422_2325
    for b in s.utf8 {
        hash ^= UInt64(b)
        hash &*= 0x0000_0100_0000_01b3
    }
    return String(hash, radix: 16)
}

let env = ProcessInfo.processInfo.environment
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let artifactBundleRelPath = "Artifacts/_CDecaf448.artifactbundle"
let hasArtifactBundle = FileManager.default.fileExists(
    atPath: packageDir
        .appendingPathComponent(artifactBundleRelPath)
        .appendingPathComponent("info.json")
        .path
)

var targets: [Target] = []

if hasArtifactBundle {
    targets.append(
        .binaryTarget(
            name: "_CDecaf448",
            path: artifactBundleRelPath
        )
    )
    targets.append(
        .target(
            name: "Decaf448",
            dependencies: ["_CDecaf448"],
            path: "Sources/Decaf448"
        )
    )
} else {
    let optimize = env["DECAF448_ZIG_OPTIMIZE"] ?? "ReleaseFast"
    let targetTriple = hostTarget(env: env)
    let ffiPlugins: [Target.PluginUsage]
    let linkerFlags: [String]

    if let libDir = env["DECAF448_LIB_DIR"], !libDir.isEmpty {
        linkerFlags = ["\(libDir)/libdecaf448.a"]
        ffiPlugins = []
    } else {
        let keyHash = fnv1a64Hex("decaf448-0.2.0|\(optimize)|\(targetTriple)")
        let outLibDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("decaf448-swift-\(keyHash)").path
        linkerFlags = ["\(outLibDir)/libdecaf448.a"]
        ffiPlugins = [.plugin(name: "ZigBuildPlugin")]
        targets.append(
            .plugin(
                name: "ZigBuildPlugin",
                capability: .buildTool(),
                path: "Plugins/ZigBuildPlugin"
            )
        )
    }

    targets.append(
        .target(
            name: "_CDecaf448",
            path: "Sources/_CDecaf448",
            publicHeadersPath: "include"
        )
    )
    targets.append(
        .target(
            name: "Decaf448",
            dependencies: ["_CDecaf448"],
            path: "Sources/Decaf448",
            linkerSettings: [.unsafeFlags(linkerFlags)],
            plugins: ffiPlugins
        )
    )
}

var testSwiftSettings: [SwiftSetting] = []
var testLinkerSettings: [LinkerSetting] = []
#if os(macOS)
if !hasArtifactBundle && !(env["DEVELOPER_DIR"] ?? "").contains("Xcode.app") {
    testSwiftSettings.append(.unsafeFlags([
        "-plugin-path",
        "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing",
    ]))
    testLinkerSettings.append(.unsafeFlags([
        "-Xlinker", "-rpath",
        "-Xlinker", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
    ]))
}
#endif

var testExcludes: [String] = []
if FileManager.default.fileExists(
    atPath: packageDir
        .appendingPathComponent("Tests")
        .appendingPathComponent("Decaf448Tests")
        .appendingPathComponent("Fixtures")
        .path
) {
    testExcludes.append("Fixtures")
}

targets.append(
    .testTarget(
        name: "Decaf448Tests",
        dependencies: ["Decaf448", "_CDecaf448"],
        path: "Tests/Decaf448Tests",
        exclude: testExcludes,
        swiftSettings: testSwiftSettings,
        linkerSettings: testLinkerSettings
    )
)

let package = Package(
    name: "decaf448",
    platforms: [
        .macOS(.v14),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "decaf448",
            targets: ["Decaf448"]
        ),
    ],
    targets: targets
)
