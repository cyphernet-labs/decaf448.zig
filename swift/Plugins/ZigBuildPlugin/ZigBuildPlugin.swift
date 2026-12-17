import Foundation
import PackagePlugin

@main
struct ZigBuildPlugin: BuildToolPlugin {
    private static func findZigPath(env: [String: String]) throws -> String {
        if let explicit = env["ZIG"], !explicit.isEmpty, FileManager.default.isExecutableFile(atPath: explicit) {
            return explicit
        }
        var searchDirs: [String] = []
        if let pathEnv = env["PATH"] {
            searchDirs.append(contentsOf: pathEnv.split(separator: ":").map(String.init))
        }
        searchDirs.append(contentsOf: ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"])
        for dir in searchDirs {
            let candidate = "\(dir)/zig"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        throw ZigPluginError.zigNotFound
    }

    private static func collectInputs(in directory: URL) -> [URL] {
        var files: [URL] = []
        let resolved = directory.resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(
            at: resolved,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else {
            return files
        }
        for case let url as URL in enumerator {
            if url.pathExtension == "zig" || url.pathExtension == "h" {
                files.append(url)
            }
        }
        files.sort { $0.path < $1.path }
        return files
    }

    private static func hostTarget(env: [String: String]) -> String {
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

    private static func fnv1a64Hex(_ s: String) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for b in s.utf8 {
            hash ^= UInt64(b)
            hash &*= 0x0000_0100_0000_01b3
        }
        return String(hash, radix: 16)
    }

    func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] {
        let env = ProcessInfo.processInfo.environment
        let zigPath = try Self.findZigPath(env: env)
        let optimize = env["DECAF448_ZIG_OPTIMIZE"] ?? "ReleaseFast"
        let targetTriple = Self.hostTarget(env: env)

        let pkgDir = context.package.directoryURL
        let bundledZigDir = pkgDir.appendingPathComponent("zig")
        let repoRoot = pkgDir.deletingLastPathComponent()

        let zigSrc: URL
        let zigInclude: URL
        let bundledCApi = bundledZigDir.appendingPathComponent("src/c_api.zig").resolvingSymlinksInPath()
        if FileManager.default.fileExists(atPath: bundledCApi.path) {
            zigSrc = bundledZigDir.appendingPathComponent("src").resolvingSymlinksInPath()
            zigInclude = bundledZigDir.appendingPathComponent("include").resolvingSymlinksInPath()
        } else {
            zigSrc = repoRoot.appendingPathComponent("src")
            zigInclude = repoRoot.appendingPathComponent("include")
        }

        let decafCApi = zigSrc.appendingPathComponent("c_api.zig")
        let keyHash = Self.fnv1a64Hex("decaf448-0.2.0|\(optimize)|\(targetTriple)")
        let outLibDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("decaf448-swift-\(keyHash)").path

        let workDir = context.pluginWorkDirectoryURL
        let stampSwift = workDir.appendingPathComponent("_ZigBuildStamp.swift")
        let localCache = workDir.appendingPathComponent("zig-local-cache").path
        let globalCache = workDir.appendingPathComponent("zig-global-cache").path

        let inputs = Self.collectInputs(in: zigSrc) + Self.collectInputs(in: zigInclude)

        let inlineScript = """
        out_dir="$1"
        shift
        mkdir -p "$out_dir" "$1" "$2"
        export ZIG_LOCAL_CACHE_DIR="$1"
        export ZIG_GLOBAL_CACHE_DIR="$2"
        if [ -n "$5" ]; then
            "$3" build-lib -static "-O$4" -fPIC "-target" "$5" "-femit-bin=$out_dir/libdecaf448.a" "-Mroot=$6"
        else
            "$3" build-lib -static "-O$4" -fPIC "-femit-bin=$out_dir/libdecaf448.a" "-Mroot=$6"
        fi
        printf '%s\\n' 'internal enum _Decaf448ZigBuildStamp {}' > "$7"
        """

        return [
            .buildCommand(
                displayName: "Compile freestanding libdecaf448.a via Zig (\(optimize))",
                executable: URL(fileURLWithPath: "/bin/sh"),
                arguments: [
                    "-eu",
                    "-c",
                    inlineScript,
                    "zig-build",
                    outLibDir,
                    localCache,
                    globalCache,
                    zigPath,
                    optimize,
                    targetTriple,
                    decafCApi.path,
                    stampSwift.path,
                ],
                inputFiles: inputs,
                outputFiles: [stampSwift]
            ),
        ]
    }
}

enum ZigPluginError: Error, CustomStringConvertible {
    case zigNotFound

    var description: String {
        "Failed to locate `zig` executable (install Zig 0.17.1+, set `ZIG=/path/to/zig`, or set `DECAF448_LIB_DIR`)"
    }
}
