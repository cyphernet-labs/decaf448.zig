package io.cyphernet.decaf448

import java.io.File
import java.lang.foreign.Arena
import java.lang.foreign.Linker
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/**
 * Cross-platform native shared library loader and Panama `Linker` helpers for `libdecaf448`.
 *
 * Also exposes [loadEmbeddedOrZigLibrary] and [sizeTLayout] so downstream Kotlin
 * packages (`x448decaf`, `schnorr448`) can load their own native shared libraries
 * without duplicating OS/CPU detection, JAR extraction, or Zig cache logic.
 */
object Decaf448Native {
    data class PlatformInfo(
        val resourceId: String,
        val zigTriple: String,
        val libPrefix: String,
        val libSuffix: String,
    ) {
        fun sharedLibName(baseName: String): String = "$libPrefix$baseName$libSuffix"
    }

    val platform: PlatformInfo by lazy { detectPlatform() }

    val linker: Linker = Linker.nativeLinker()

    val sizeTLayout: ValueLayout =
        (linker.canonicalLayouts()["size_t"] as? ValueLayout) ?: ValueLayout.JAVA_LONG

    private val libraryArena: Arena = Arena.global()

    val lookup: SymbolLookup by lazy {
        loadEmbeddedOrZigLibrary(
            arena = libraryArena,
            baseName = "decaf448",
            explicitPathEnv = "DECAF448_LIB_PATH",
            explicitDirEnv = "DECAF448_LIB_DIR",
            optimizeEnv = "DECAF448_ZIG_OPTIMIZE",
            resourceRoot = "/io/cyphernet/decaf448/native",
            resourceAnchor = Decaf448Native::class.java,
            fallbackSourcePaths = listOf(
                Path.of("zig/src/c_api.zig"),
                Path.of("kotlin/zig/src/c_api.zig"),
                Path.of("src/c_api.zig"),
                Path.of("../src/c_api.zig"),
            ),
        )
    }

    fun detectPlatform(): PlatformInfo {
        val osRaw = System.getProperty("os.name", "").lowercase()
        val archRaw = System.getProperty("os.arch", "").lowercase()

        val arch = when (archRaw) {
            "aarch64", "arm64" -> "aarch64"
            "x86_64", "amd64" -> "x86_64"
            else -> error("Unsupported CPU architecture for Panama FFM native library: $archRaw")
        }

        return when {
            osRaw.contains("mac") || osRaw.contains("darwin") -> PlatformInfo(
                resourceId = "macos-$arch",
                zigTriple = "$arch-macos.14.0",
                libPrefix = "lib",
                libSuffix = ".dylib",
            )
            osRaw.contains("linux") -> PlatformInfo(
                resourceId = "linux-$arch",
                zigTriple = "$arch-linux-gnu",
                libPrefix = "lib",
                libSuffix = ".so",
            )
            osRaw.contains("win") -> PlatformInfo(
                resourceId = "windows-$arch",
                zigTriple = "$arch-windows-gnu",
                libPrefix = "",
                libSuffix = ".dll",
            )
            else -> error("Unsupported operating system for Panama FFM native library: $osRaw")
        }
    }

    /**
     * Resolves and loads a native shared library into `arena` using:
     * 1. `explicitPathEnv` (`<BASE>_LIB_PATH`)
     * 2. `explicitDirEnv` (`<BASE>_LIB_DIR/<sharedLibName>`)
     * 3. Embedded JAR classpath resource (`<resourceRoot>/<os>-<arch>/<sharedLibName>`)
     * 4. Cached on-demand `zig build-lib -dynamic` build from `fallbackSourcePaths`
     */
    fun loadEmbeddedOrZigLibrary(
        arena: Arena,
        baseName: String,
        explicitPathEnv: String,
        explicitDirEnv: String,
        optimizeEnv: String,
        resourceRoot: String,
        resourceAnchor: Class<*>,
        fallbackSourcePaths: List<Path>,
    ): SymbolLookup {
        val plat = platform
        val libFilename = plat.sharedLibName(baseName)

        System.getenv(explicitPathEnv)?.takeIf { it.isNotBlank() }?.let { raw ->
            val p = Path.of(raw)
            if (Files.isRegularFile(p)) {
                return SymbolLookup.libraryLookup(p.toAbsolutePath(), arena)
            }
        }

        System.getenv(explicitDirEnv)?.takeIf { it.isNotBlank() }?.let { dir ->
            val candidate = Path.of(dir).resolve(libFilename)
            if (Files.isRegularFile(candidate)) {
                return SymbolLookup.libraryLookup(candidate.toAbsolutePath(), arena)
            }
        }

        val resourcePath = "$resourceRoot/${plat.resourceId}/$libFilename"
        resourceAnchor.getResourceAsStream(resourcePath)?.use { stream ->
            val tempDir = Files.createTempDirectory("$baseName-jni-")
            val extracted = tempDir.resolve(libFilename)
            Files.copy(stream, extracted, StandardCopyOption.REPLACE_EXISTING)
            extracted.toFile().deleteOnExit()
            tempDir.toFile().deleteOnExit()
            return SymbolLookup.libraryLookup(extracted, arena)
        }

        val cApiPath = fallbackSourcePaths
            .map { it.toAbsolutePath().normalize() }
            .firstOrNull { Files.isRegularFile(it) }
            ?: error(
                "Could not find bundled $resourcePath on classpath or Zig source among $fallbackSourcePaths " +
                    "(set $explicitDirEnv or bundle native resources)"
            )

        val realCApi = cApiPath.toRealPath()
        val zigBin = findZigExecutable()
        val optimize = System.getenv(optimizeEnv)?.takeIf { it.isNotBlank() } ?: "ReleaseFast"
        val fingerprint = sourceFingerprint(realCApi.parent)
        val hash = fnv1a64Hex("$baseName-kt-0.2.0|${plat.zigTriple}|$optimize|$fingerprint")
        val cacheDir = Path.of(System.getProperty("java.io.tmpdir")).resolve("$baseName-kotlin-$hash")
        val outLib = cacheDir.resolve(libFilename)

        if (!Files.isRegularFile(outLib)) {
            Files.createDirectories(cacheDir)
            val localCache = cacheDir.resolve("zig-local-cache").also { Files.createDirectories(it) }
            val globalCache = cacheDir.resolve("zig-global-cache").also { Files.createDirectories(it) }
            val tmpLib = cacheDir.resolve("$libFilename.${ProcessHandle.current().pid()}.tmp")

            val pb = ProcessBuilder(
                zigBin,
                "build-lib",
                "-dynamic",
                "-O$optimize",
                "-fPIC",
                "-target",
                plat.zigTriple,
                "-femit-bin=${tmpLib.toAbsolutePath()}",
                "-Mroot=${realCApi.toAbsolutePath()}",
            )
            pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.toAbsolutePath().toString()
            pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.toAbsolutePath().toString()
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            val rc = proc.waitFor()
            check(rc == 0) {
                "zig build-lib failed for $baseName (${plat.zigTriple}, rc=$rc):\n$output"
            }
            Files.move(tmpLib, outLib, StandardCopyOption.REPLACE_EXISTING)
        }

        return SymbolLookup.libraryLookup(outLib, arena)
    }

    private fun findZigExecutable(): String {
        System.getenv("ZIG")?.takeIf { it.isNotBlank() && File(it).canExecute() }?.let { return it }
        val exe = if (platform.resourceId.startsWith("windows")) "zig.exe" else "zig"
        val dirs = (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() } +
            listOf("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
        for (dir in dirs) {
            val f = File(dir, exe)
            if (f.canExecute()) return f.absolutePath
        }
        error("Failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
    }

    private fun sourceFingerprint(srcDir: Path): String {
        val entries = mutableListOf<String>()
        for (dir in listOfNotNull(srcDir, srcDir.parent?.resolve("include"))) {
            if (!Files.isDirectory(dir)) continue
            val realDir = dir.toRealPath()
            Files.list(realDir).use { stream ->
                stream.sorted().forEach { p ->
                    val name = p.fileName.toString()
                    if ((name.endsWith(".zig") || name.endsWith(".h")) && Files.isRegularFile(p)) {
                        entries.add("$name:${Files.size(p)}:${Files.getLastModifiedTime(p).toMillis()}")
                    }
                }
            }
        }
        return entries.joinToString("|")
    }

    private fun fnv1a64Hex(input: String): String {
        var hash = -0x340d631b7bdddcdbL // 0xcbf29ce484222325uL
        val prime = 0x100000001b3L
        for (b in input.encodeToByteArray()) {
            hash = hash xor (b.toLong() and 0xffL)
            hash *= prime
        }
        return java.lang.Long.toUnsignedString(hash, 16).padStart(16, '0')
    }
}
