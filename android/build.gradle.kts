// The Android host for tunnet-mobile: VpnService, JNI facade, Keystore, LAN
// and multicast handling, and the agent `.so` built with cargo-ndk.
// Apps consume it with `includeBuild` and depend on `io.tunnet:tunnet-android`.
plugins {
    id("com.android.library") version "9.4.0"
    id("com.google.protobuf") version "0.10.0"
}

val workspaceRoot: File = projectDir.parentFile

/** `[workspace.package].version` from the core Cargo.toml. */
fun cargoWorkspaceVersion(): String {
    val lines = File(workspaceRoot, "Cargo.toml").readLines()
    val start = lines.indexOfFirst { it.trim() == "[workspace.package]" }
    return lines.drop(start + 1)
        .takeWhile { !it.trim().startsWith("[") }
        .firstNotNullOfOrNull { Regex("""^version\s*=\s*"([^"]+)"""").find(it.trim()) }
        ?.groupValues?.get(1)
        ?: throw GradleException("no [workspace.package] version in Cargo.toml")
}

group = "io.tunnet"
version = cargoWorkspaceVersion()

val NDK_VERSION = "30.0.16248370"
val NDK_PLATFORM = 26
val AGENT_CRATE = "tunnet-mobile"
val CARGO_NDK_VERSION = "4.1.2"

val debugAbis = listOf("arm64-v8a", "x86_64")
val releaseAbis = listOf("arm64-v8a")

// `-Ptunnet.abis=arm64-v8a` builds one ABI, halving the Rust build for a phone.
val abiOverride: List<String>? = providers.gradleProperty("tunnet.abis").orNull
    ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty)

android {
    // Distinct from the io.tunnet.android package so the Expo app, whose
    // namespace is io.tunnet.android, can host these sources without an R clash.
    namespace = "io.tunnet.mobile"
    compileSdk {
        version = release(37) {
            minorApiLevel = 0
        }
    }
    ndkVersion = NDK_VERSION

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    sourceSets {
        getByName("main") {
            (this as ExtensionAware).extensions.getByName<SourceDirectorySet>("proto")
                .srcDir(File(workspaceRoot, "proto"))
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint {
        abortOnError = true
        disable += "ChromeOsAbiSupport"
    }
}

protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:4.36.2"
    }
    generateProtoTasks {
        all().forEach { task ->
            task.builtins {
                create("java") {
                    option("lite")
                }
            }
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.19.1")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    api("com.google.protobuf:protobuf-javalite:4.36.2")
    testImplementation("junit:junit:4.13.2")
}

fun androidSdkDir(): File {
    val env = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
    if (env != null && File(env).isDirectory) return File(env)
    val props = rootProject.file("local.properties")
    if (props.isFile) {
        val sdk = props.readLines()
            .firstOrNull { it.trim().startsWith("sdk.dir=") }
            ?.substringAfter("=")
            ?.trim()
            ?.replace("\\\\", "\\")
        if (sdk != null && File(sdk).isDirectory) return File(sdk)
    }
    throw GradleException("ANDROID_HOME / ANDROID_SDK_ROOT is not set and local.properties has no sdk.dir")
}

val rustInputs = files(
    fileTree(workspaceRoot) {
        include(
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/**",
            "crates/**/*.rs",
            "crates/**/Cargo.toml",
            "proto/**/*.proto",
        )
        exclude("**/target/**", "**/build/**")
    },
)

androidComponents {
    onVariants { variant ->
        val release = variant.buildType == "release"
        val taskName = "cargoNdk${variant.name.replaceFirstChar { it.uppercase() }}"
        val cargo = tasks.register<CargoNdkBuild>(taskName) {
            group = "rust"
            description = "Build $AGENT_CRATE for the ${variant.name} variant via cargo-ndk."
            crate.set(AGENT_CRATE)
            // A debug agent is ~800 MB per ABI unstripped; ship the release
            // profile in every variant.
            cargoRelease.set(true)
            platform.set(NDK_PLATFORM)
            ndkHome.set(File(androidSdkDir(), "ndk/$NDK_VERSION").absolutePath)
            ndkVersion.set(NDK_VERSION)
            cargoNdkVersion.set(CARGO_NDK_VERSION)
            abis.set(abiOverride ?: if (release) releaseAbis else debugAbis)
            repoRoot.set(workspaceRoot)
            outDir.set(layout.buildDirectory.dir("rustJniLibs/${variant.name}"))
            rustSources.from(rustInputs)
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargo, CargoNdkBuild::outDir)
    }
}
