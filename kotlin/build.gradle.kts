import org.gradle.api.tasks.testing.Test
import java.io.File

plugins {
    kotlin("jvm") version "2.1.10"
    `java-library`
    `maven-publish`
    signing
}

group = providers.gradleProperty("mavenGroup").orElse("io.cyphernet").get()
version = providers.gradleProperty("mavenVersion").orElse("0.2.0").get()

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(22))
    }
    withSourcesJar()
    withJavadocJar()
}

kotlin {
    jvmToolchain(22)
}

private data class ZigTargetSpec(
    val resourceId: String,
    val zigTriple: String,
    val libFilename: String,
)

private val allZigTargets = listOf(
    ZigTargetSpec("macos-aarch64", "aarch64-macos.14.0", "libdecaf448.dylib"),
    ZigTargetSpec("macos-x86_64", "x86_64-macos.14.0", "libdecaf448.dylib"),
    ZigTargetSpec("linux-x86_64", "x86_64-linux-gnu", "libdecaf448.so"),
    ZigTargetSpec("linux-aarch64", "aarch64-linux-gnu", "libdecaf448.so"),
    ZigTargetSpec("windows-x86_64", "x86_64-windows-gnu", "decaf448.dll"),
    ZigTargetSpec("windows-aarch64", "aarch64-windows-gnu", "decaf448.dll"),
)

private fun hostZigTarget(): ZigTargetSpec {
    val osName = System.getProperty("os.name").lowercase()
    val archName = System.getProperty("os.arch").lowercase()
    val osPart = when {
        osName.contains("mac") || osName.contains("darwin") -> "macos"
        osName.contains("linux") -> "linux"
        osName.contains("win") -> "windows"
        else -> error("Unsupported host OS: $osName")
    }
    val archPart = when (archName) {
        "aarch64", "arm64" -> "aarch64"
        "amd64", "x86_64" -> "x86_64"
        else -> error("Unsupported host CPU architecture: $archName")
    }
    val key = "$osPart-$archPart"
    return allZigTargets.first { it.resourceId == key }
}

private fun locateZig(): String {
    System.getenv("ZIG")?.takeIf { it.isNotBlank() && File(it).canExecute() }?.let { return it }
    val pathDirs = (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() }
    val exe = if (System.getProperty("os.name").lowercase().contains("win")) "zig.exe" else "zig"
    for (dir in pathDirs + listOf("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")) {
        val f = File(dir, exe)
        if (f.canExecute()) return f.absolutePath
    }
    error("Failed to locate `zig` executable (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
}

private fun resolveCApiSource(): File {
    val bundled = projectDir.resolve("zig/src/c_api.zig").canonicalFile
    if (bundled.isFile) return bundled
    val repo = projectDir.parentFile.resolve("src/c_api.zig").canonicalFile
    if (repo.isFile) return repo
    error("Unable to locate src/c_api.zig")
}

val generatedNativesDir = layout.buildDirectory.dir("generated/zig-natives")

val compileZigNative by tasks.registering {
    val optimize = System.getenv("DECAF448_ZIG_OPTIMIZE") ?: "ReleaseFast"
    outputs.dir(generatedNativesDir)
    doLast {
        val zig = locateZig()
        val cApi = resolveCApiSource()
        val spec = hostZigTarget()
        val outDir = generatedNativesDir.get().asFile.resolve("io/cyphernet/decaf448/native/${spec.resourceId}")
        outDir.mkdirs()
        val localCache = layout.buildDirectory.dir("tmp/zig-local-cache").get().asFile.apply { mkdirs() }
        val globalCache = layout.buildDirectory.dir("tmp/zig-global-cache").get().asFile.apply { mkdirs() }

        val pb = ProcessBuilder(
            zig,
            "build-lib",
            "-dynamic",
            "-O$optimize",
            "-fPIC",
            "-target",
            spec.zigTriple,
            "-femit-bin=${outDir.resolve(spec.libFilename).absolutePath}",
            "-Mroot=${cApi.absolutePath}",
        )
        pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.absolutePath
        pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.absolutePath
        pb.inheritIO()
        val rc = pb.start().waitFor()
        check(rc == 0) { "zig build-lib failed with exit code $rc" }
    }
}

val compileAllZigNatives by tasks.registering {
    val optimize = System.getenv("DECAF448_ZIG_OPTIMIZE") ?: "ReleaseFast"
    outputs.dir(generatedNativesDir)
    doLast {
        val zig = locateZig()
        val cApi = resolveCApiSource()
        val localCache = layout.buildDirectory.dir("tmp/zig-local-cache").get().asFile.apply { mkdirs() }
        val globalCache = layout.buildDirectory.dir("tmp/zig-global-cache").get().asFile.apply { mkdirs() }

        for (spec in allZigTargets) {
            val outDir = generatedNativesDir.get().asFile.resolve("io/cyphernet/decaf448/native/${spec.resourceId}")
            outDir.mkdirs()
            val pb = ProcessBuilder(
                zig,
                "build-lib",
                "-dynamic",
                "-O$optimize",
                "-fPIC",
                "-target",
                spec.zigTriple,
                "-femit-bin=${outDir.resolve(spec.libFilename).absolutePath}",
                "-Mroot=${cApi.absolutePath}",
            )
            pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.absolutePath
            pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.absolutePath
            pb.inheritIO()
            val rc = pb.start().waitFor()
            check(rc == 0) { "zig build-lib (${spec.resourceId}) failed with exit code $rc" }
        }
    }
}

sourceSets {
    main {
        resources.srcDir(generatedNativesDir)
    }
}

tasks.named("processResources") {
    dependsOn(
        if (providers.gradleProperty("bundleAllNatives").isPresent) {
            compileAllZigNatives
        } else {
            compileZigNative
        }
    )
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "decaf448"
            from(components["java"])
            pom {
                name.set("decaf448")
                description.set(
                    "RFC 9496 Decaf448 prime-order elliptic curve group, scalar arithmetic, key derivation, and homomorphic additive tweaking via Project Panama FFM."
                )
                url.set("https://github.com/cyphernet-labs/decaf448.zig")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("dr-orlovsky")
                        name.set("Dr Maxim Orlovsky")
                        email.set("orlovsky@cyphernet.io")
                        organization.set("Cyphernet Labs")
                        organizationUrl.set("https://cyphernet.io")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/cyphernet-labs/decaf448.zig.git")
                    developerConnection.set("scm:git:ssh://git@github.com/cyphernet-labs/decaf448.zig.git")
                    url.set("https://github.com/cyphernet-labs/decaf448.zig")
                }
            }
        }
    }
}

signing {
    isRequired = providers.gradleProperty("signArtifacts").isPresent
    useGpgCmd()
    sign(publishing.publications["mavenJava"])
}
