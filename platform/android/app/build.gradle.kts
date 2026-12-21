import com.android.build.api.variant.ApplicationVariant
import groovy.json.JsonSlurper
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.application)
}

// ---------------------------------------------------------------------------------------------------------
// Product metadata: nsh.json is the single source of truth (same as every other Dingo platform).
// ---------------------------------------------------------------------------------------------------------
val repoRoot: File = rootDir.resolve("../..").canonicalFile
val buildScript: File = repoRoot.resolve("scripts/build-android.sh")
val runtimeDir: File = rootDir.resolve("runtime")

val nshJson = JsonSlurper().parse(repoRoot.resolve("nsh.json")) as Map<*, *>
val productVersion = nshJson["version"] as String
val productBuild = (nshJson["build"] as Number).toInt()
val pinnedNsh = (nshJson["nsh"] as String).removePrefix("=")
require(Regex("""\d+\.\d+\.\d+""").matches(productVersion)) { "nsh.json version must be MAJOR.MINOR.PATCH, got $productVersion" }
require(productBuild in 1..2_100_000_000) { "nsh.json build must be a positive Android versionCode, got $productBuild" }
require(pinnedNsh == "0.10.0") { "platform/android is written against NSH 0.10.0 (nsh.json pins $pinnedNsh)" }

// Update feed trust: the public key nsh.json's updater uses on other platforms. Optional; without it the app
// reports that updating is not configured instead of trusting anything.
val updatePublicKey: String = (System.getenv("DINGO_UPDATE_KEY") ?: "").also {
    require(it.isEmpty() || Regex("""[A-Za-z0-9+/=_-]{16,200}""").matches(it)) { "DINGO_UPDATE_KEY must be a base64 public key" }
}

// ---------------------------------------------------------------------------------------------------------
// Release signing: only from the environment, never a file in the repository, never the debug key.
//   DINGO_ANDROID_KEYSTORE, DINGO_ANDROID_STORE_PASSWORD, DINGO_ANDROID_KEY_ALIAS, [DINGO_ANDROID_KEY_PASSWORD]
// Without them `assembleRelease` fails, unless DINGO_ANDROID_ALLOW_UNSIGNED=1 (CI): then the APK is unsigned,
// cannot be installed, its versionName carries -ci-unsigned and BuildConfig.PRODUCTION_RELEASE is false.
// ---------------------------------------------------------------------------------------------------------
fun env(name: String): String? = System.getenv(name)?.takeIf { it.isNotEmpty() }

val signingNames = listOf("DINGO_ANDROID_KEYSTORE", "DINGO_ANDROID_STORE_PASSWORD", "DINGO_ANDROID_KEY_ALIAS")
val signingPresent = signingNames.filter { env(it) != null }
val signingComplete = signingPresent.size == signingNames.size
val allowUnsigned = env("DINGO_ANDROID_ALLOW_UNSIGNED") == "1"
val productionRelease = signingComplete

abstract class CheckReleaseSigning : DefaultTask() {
    @get:Input abstract val problem: Property<String>

    @TaskAction
    fun check() {
        val message = problem.get()
        if (message.isNotEmpty()) throw GradleException(message)
    }
}

val releaseSigningProblem: String = when {
    signingComplete -> {
        val store = File(env("DINGO_ANDROID_KEYSTORE")!!)
        if (!store.isFile) "DINGO_ANDROID_KEYSTORE does not name a file" else ""
    }
    signingPresent.isNotEmpty() ->
        "Incomplete release signing environment: set all of ${signingNames.joinToString()} (got only ${signingPresent.joinToString()})."
    allowUnsigned -> ""
    else ->
        "Release signing is not configured. Set ${signingNames.joinToString()} to build the production APK, or " +
            "DINGO_ANDROID_ALLOW_UNSIGNED=1 for a CI-only unsigned artifact that is not a release."
}

// ---------------------------------------------------------------------------------------------------------
// Tasks that run scripts/build-android.sh: NSH Java sources, NSH TSX bundle, Rust runtime.
// ---------------------------------------------------------------------------------------------------------
abstract class ScriptTask : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations
    @get:Internal abstract val script: RegularFileProperty
    @get:Internal abstract val repo: DirectoryProperty

    protected fun run(vararg args: String, extraEnv: Map<String, String> = emptyMap()) {
        exec.exec {
            workingDir = repo.get().asFile
            commandLine(listOf("bash", script.get().asFile.path) + args)
            extraEnv.forEach { (k, v) -> environment(k, v) }
        }
    }
}

/** Java half of NSH 0.10.0: the exact `java/` tree of the nsh-platform-android crate the Rust runtime links. */
abstract class PrepareNshJava : ScriptTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val lockFiles: ConfigurableFileCollection

    @TaskAction
    fun prepare() = run("nsh-java", "--out", outputDir.get().asFile.path)
}

/** The Mobile.tsx release bytecode bundle, capabilities.json, app.json and bundled assets. */
abstract class BuildNshBundle : ScriptTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val sources: ConfigurableFileCollection

    @TaskAction
    fun bundle() = run("nsh-bundle", "--out", outputDir.get().asFile.path)
}

/** libdingo_android.so for each ABI, shipped as jniLibs/<abi>/libnsh.so (NSH's Java loads "nsh"). */
abstract class BuildRuntime : ScriptTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val profile: Property<String>
    @get:Input abstract val embedServer: Property<Boolean>
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) abstract val sources: ConfigurableFileCollection

    @TaskAction
    fun build() = run(
        "rust", "--out", outputDir.get().asFile.path,
        "--abis", abis.get().joinToString(","), "--profile", profile.get(),
        extraEnv = mapOf("DINGO_ANDROID_EMBED_SERVER" to embedServer.get().toString()),
    )
}

fun repoTree(vararg dirs: String) = files(dirs.map { dir ->
    fileTree(repoRoot.resolve(dir)) {
        exclude("**/target/**", "**/build/**", "**/.gradle/**", "**/.nsh/**", "**/node_modules/**")
    }
})

android {
    namespace = "net.xvv.dingo"
    compileSdk = 36
    ndkVersion = "27.1.12297006"

    defaultConfig {
        applicationId = "net.xvv.dingo"
        minSdk = 29
        targetSdk = 36
        versionCode = productBuild
        versionName = productVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "UPDATE_PUBLIC_KEY", "\"$updatePublicKey\"")
        buildConfigField("String", "NSH_VERSION", "\"$pinnedNsh\"")
    }

    buildFeatures {
        aidl = true
        buildConfig = true
    }

    signingConfigs {
        if (signingComplete) {
            create("release") {
                storeFile = File(env("DINGO_ANDROID_KEYSTORE")!!)
                storePassword = env("DINGO_ANDROID_STORE_PASSWORD")
                keyAlias = env("DINGO_ANDROID_KEY_ALIAS")
                keyPassword = env("DINGO_ANDROID_KEY_PASSWORD") ?: env("DINGO_ANDROID_STORE_PASSWORD")
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            isDebuggable = true
            // Real architectures only: arm64 devices/emulators and x86_64 emulators.
            ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
            buildConfigField("boolean", "PRODUCTION_RELEASE", "false")
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            ndk { abiFilters += listOf("arm64-v8a") }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (signingComplete) {
                signingConfig = signingConfigs.getByName("release")
            } else {
                // Never the debug key: an unsigned artifact stays unsigned and visibly not a release.
                signingConfig = null
                versionNameSuffix = "-ci-unsigned"
            }
            buildConfigField("boolean", "PRODUCTION_RELEASE", productionRelease.toString())
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            // Uncompressed, page-aligned (16 KiB) native libraries mapped straight from the APK.
            useLegacyPackaging = false
        }
        resources.excludes += listOf("/META-INF/{AL2.0,LGPL2.1}", "/META-INF/*.version", "DebugProbesKt.bin")
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    testOptions {
        animationsDisabled = true
    }
}

dependencies {
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    // Ed25519 verification of the signed update feed on API 29-32 (the platform has Ed25519 only from API 33).
    implementation(libs.bouncycastle.bcprov)

    testImplementation(libs.junit)
    testImplementation(libs.org.json)

    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.junit)
}

val checkReleaseSigning = tasks.register<CheckReleaseSigning>("checkDingoReleaseSigning") {
    group = "verification"
    description = "Fails the release build when signing is missing or half-configured."
    problem.set(releaseSigningProblem)
}
tasks.matching { it.name == "preReleaseBuild" }.configureEach { dependsOn(checkReleaseSigning) }

androidComponents {
    onVariants { variant: ApplicationVariant ->
        val cap = variant.name.replaceFirstChar { it.uppercase() }
        val gen = layout.buildDirectory.dir("generated/dingo/${variant.name}")
        val release = variant.buildType == "release"

        val nshJava = tasks.register<PrepareNshJava>("prepareNshJava$cap") {
            group = "dingo"
            description = "Copies NSH 0.10.0's Java runtime from the crate the Rust runtime links."
            script.set(buildScript)
            repo.set(repoRoot)
            lockFiles.from(runtimeDir.resolve("Cargo.toml"), runtimeDir.resolve("Cargo.lock"), buildScript)
            outputDir.set(gen.map { it.dir("nsh-java") })
        }
        variant.sources.java?.addGeneratedSourceDirectory(nshJava, PrepareNshJava::outputDir)

        val bundle = tasks.register<BuildNshBundle>("buildNshBundle$cap") {
            group = "dingo"
            description = "Builds the Mobile.tsx release bundle with the pinned nsh CLI."
            script.set(buildScript)
            repo.set(repoRoot)
            sources.from(
                repoTree("src", "locales", "assets", "ext/dingo-native", "crates"),
                files(
                    listOf(
                        "Mobile.tsx", "nsh.json", "nsh.lock", "tsconfig.json",
                        "scripts/capabilities-ci/verify-capabilities.py",
                    ).map { repoRoot.resolve(it) },
                ),
                buildScript,
            )
            outputDir.set(gen.map { it.dir("assets") })
        }
        variant.sources.assets?.addGeneratedSourceDirectory(bundle, BuildNshBundle::outputDir)

        val runtime = tasks.register<BuildRuntime>("buildDingoRuntime$cap") {
            group = "dingo"
            description = "Builds libdingo_android.so (Rust) and ships it as libnsh.so."
            script.set(buildScript)
            repo.set(repoRoot)
            abis.set(if (release) listOf("arm64-v8a") else listOf("arm64-v8a", "x86_64"))
            profile.set(System.getenv("DINGO_ANDROID_RUST_PROFILE") ?: "release")
            embedServer.set(System.getenv("DINGO_ANDROID_EMBED_SERVER") == "true")
            sources.from(
                fileTree(runtimeDir) { exclude("target/**", "build/**") },
                repoTree("ext/dingo-native", "crates", "engine"),
                buildScript,
            )
            outputDir.set(gen.map { it.dir("jniLibs") })
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(runtime, BuildRuntime::outputDir)
    }
}
