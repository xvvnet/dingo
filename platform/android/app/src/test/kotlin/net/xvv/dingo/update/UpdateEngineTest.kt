package net.xvv.dingo.update

import android.content.Intent
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class UpdateEngineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val certDigest = "aa".repeat(32)
    private lateinit var pubKeyB64: String
    private lateinit var seed: ByteArray
    private lateinit var server: HttpServer
    private lateinit var serverBaseUrl: String
    private lateinit var store: ApkUpdateStore

    private val apkBytes = ByteArray(128 * 1024) { i -> ((i * 31) and 0xFF).toByte() }
    private lateinit var apkSha256: String

    private val installed = ApkMetadata(
        packageName = "net.xvv.dingo",
        versionName = "1.6.5",
        versionCode = 17L,
        signingCertDigests = setOf(certDigest),
    )

    private var candidateMeta = ApkMetadata(
        packageName = "net.xvv.dingo",
        versionName = "1.7.0",
        versionCode = 18L,
        signingCertDigests = setOf(certDigest),
    )

    @Volatile
    private var manifestRouteBytes: ByteArray = ByteArray(0)

    @Volatile
    private var sigRouteBytes: ByteArray = ByteArray(0)

    @Volatile
    private var apkHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null

    private val apkRequests = AtomicInteger(0)

    @Before
    fun setUp() {
        val pair = UpdateSignatureVerifierTest.testKeyPair(0x21)
        pubKeyB64 = pair.first
        seed = pair.second
        apkSha256 = bytesToHex(MessageDigest.getInstance("SHA-256").digest(apkBytes))
        store = ApkUpdateStore(File(tempFolder.root, "updates"))
        apkRequests.set(0)

        setSignedRelease(version = "1.7.0", notes = "Stability fixes")

        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/updates/latest.json") { ex ->
            val body = manifestRouteBytes
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/v1/updates/latest.json.sig") { ex ->
            val body = sigRouteBytes
            ex.responseHeaders.add("Content-Type", "application/octet-stream")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/v1/updates/v1.7.0/Dingo-1.7.0-android-arm64-v8a.apk") { ex ->
            apkRequests.incrementAndGet()
            val custom = apkHandler
            if (custom != null) {
                custom(ex)
            } else {
                ex.responseHeaders.add("Content-Type", "application/vnd.android.package-archive")
                ex.sendResponseHeaders(200, apkBytes.size.toLong())
                ex.responseBody.use { it.write(apkBytes) }
            }
        }
        server.createContext("/v1/updates/redirect-target/Dingo-1.7.0-android-arm64-v8a.apk") { ex ->
            ex.responseHeaders.add("Content-Type", "application/vnd.android.package-archive")
            ex.sendResponseHeaders(200, apkBytes.size.toLong())
            ex.responseBody.use { it.write(apkBytes) }
        }
        server.start()
        serverBaseUrl = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    private fun setSignedRelease(version: String, notes: String? = null) {
        val notesField = if (notes != null) """"notes":"$notes",""" else ""
        val json = """
            {
              "id": "net.xvv.dingo",
              "version": "$version",
              $notesField
              "platforms": {
                "android": {
                  "url": "https://github.com/xvvnet/dingo/releases/download/v$version/Dingo-$version-android-arm64-v8a.apk",
                  "sha256": "$apkSha256",
                  "size": ${apkBytes.size}
                }
              }
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        manifestRouteBytes = json
        sigRouteBytes = UpdateSignatureVerifierTest.signManifest(seed, json)
    }

    private class FakeInstaller(
        var canInstall: Boolean = true,
        var settingsOpened: Boolean = false,
        var failLaunchConfirm: Boolean = false,
    ) : ApkPackageInstaller {
        val startedSessions = mutableListOf<Int>()
        val abandonedSessions = mutableListOf<Int>()
        var confirmLaunchCount = 0
        private var nextSessionId = 100

        override fun canRequestPackageInstalls(): Boolean = canInstall

        override fun openUnknownAppSourcesSettings(): Boolean {
            settingsOpened = true
            return true
        }

        override fun startInstallSession(
            apkFile: File,
            expectedAppPackage: String,
            onSessionCreated: (sessionId: Int) -> Unit,
        ): Int {
            val id = nextSessionId++
            onSessionCreated(id)
            startedSessions.add(id)
            return id
        }

        override fun abandonSession(sessionId: Int) {
            abandonedSessions.add(sessionId)
        }

        override fun launchUserConfirmation(confirmIntent: Intent?) {
            if (failLaunchConfirm) {
                throw UpdateException("Cannot start confirmation activity.")
            }
            confirmLaunchCount += 1
        }
    }

    private fun makeEngine(
        installer: FakeInstaller = FakeInstaller(),
        publicKey: String = pubKeyB64,
        executor: Executor = Executor { it.run() }, // Synchronous by default for deterministic tests.
    ): UpdateEngine {
        val inspector = object : ApkPackageInspector {
            override fun inspectInstalledApp(): ApkMetadata = installed
            override fun inspectArchive(apkFile: File): ApkMetadata = candidateMeta
        }
        return UpdateEngine(
            publicKeyProvider = { publicKey },
            store = store,
            transport = HttpUrlConnectionUpdateTransport(userAgent = "DingoTest/1.6.5"),
            inspector = inspector,
            installer = installer,
            executor = executor,
        )
    }

    private fun awaitState(engine: UpdateEngine, vararg targets: UpdateState): UpdateSnapshot {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            val snap = engine.request("status", serverBaseUrl)
            if (snap.state in targets) return snap
            Thread.sleep(10)
        }
        return engine.request("status", serverBaseUrl)
    }

    @Test
    fun fullProxyLifecycleCheckDownloadInstallConfirmAndSuccess() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)

        val checkSnap = engine.request("check", serverBaseUrl)
        assertEquals(UpdateState.AVAILABLE, checkSnap.state)
        assertEquals("1.7.0", checkSnap.version)
        assertEquals("Stability fixes", checkSnap.notes)

        val downloadSnap = engine.request("download", serverBaseUrl)
        assertEquals(UpdateState.READY, downloadSnap.state)
        assertEquals(apkBytes.size.toLong(), downloadSnap.received)
        assertEquals(apkBytes.size.toLong(), downloadSnap.total)
        assertTrue(store.apkFile.isFile)
        assertTrue(store.manifestFile.isFile)
        assertTrue(store.signatureFile.isFile)

        val installSnap = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.INSTALLING, installSnap.state)
        assertEquals(1, installer.startedSessions.size)
        val sessionId = installer.startedSessions.first()

        // System requests explicit user confirmation.
        engine.onInstallEvent(InstallCallbackEvent.PendingUserAction(sessionId, null))
        assertEquals(1, installer.confirmLaunchCount)
        assertEquals(UpdateState.INSTALLING, engine.request("status", serverBaseUrl).state)

        // System reports success -> staging cleared and state becomes current.
        engine.onInstallEvent(InstallCallbackEvent.Success(sessionId))
        val finalSnap = engine.request("status", serverBaseUrl)
        assertEquals(UpdateState.CURRENT, finalSnap.state)
        assertEquals("1.7.0", finalSnap.version)
        assertFalse(store.apkFile.exists())
        assertFalse(store.manifestFile.exists())
        assertFalse(store.signatureFile.exists())
    }

    @Test
    fun installWithoutPermissionOpensSettingsThenRecoversOnStatusOnceGranted() {
        val installer = FakeInstaller(canInstall = false)
        val engine = makeEngine(installer = installer)

        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)

        val deniedSnap = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.ERROR, deniedSnap.state)
        assertEquals(UpdateErrorCode.PERMISSION_OPENED, deniedSnap.code)
        assertTrue(installer.settingsOpened)
        assertTrue(installer.startedSessions.isEmpty())
        assertTrue(store.apkFile.isFile) // Verified staged APK kept for immediate install after grant.

        // Still denied on status poll -> stays in ERROR.
        assertEquals(UpdateState.ERROR, engine.request("status", serverBaseUrl).state)

        // User enables permission in Android Settings and returns to Dingo -> status recovers to READY!
        installer.canInstall = true
        val recovered = engine.request("status", serverBaseUrl)
        assertEquals(UpdateState.READY, recovered.state)
        assertEquals("1.7.0", recovered.version)

        // Now install succeeds without re-downloading.
        val installing = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.INSTALLING, installing.state)
        assertEquals(1, apkRequests.get())
        assertEquals(1, installer.startedSessions.size)
    }

    @Test
    fun installCancellationAndFailureAllowCleanRetry() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)

        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)
        assertEquals(1, apkRequests.get())

        // Attempt 1: user turns the system installer down -> not a failure: READY again (staged APK kept), with a
        // code so the UI can say so in the user's language.
        assertEquals(UpdateState.INSTALLING, engine.request("install", serverBaseUrl).state)
        val firstSession = installer.startedSessions.last()
        engine.onInstallEvent(
            InstallCallbackEvent.Failure(
                sessionId = firstSession,
                status = 3, // STATUS_FAILURE_ABORTED
                message = "Installation was cancelled.",
                isPackageCorruptOrIncompatible = false,
                code = UpdateErrorCode.INSTALL_CANCELLED,
            ),
        )
        val abortedSnap = engine.request("status", serverBaseUrl)
        assertEquals(UpdateState.READY, abortedSnap.state)
        assertEquals(UpdateErrorCode.INSTALL_CANCELLED, abortedSnap.code)
        assertEquals(null, abortedSnap.error)
        assertEquals("1.7.0", abortedSnap.version)
        assertTrue(store.apkFile.isFile)
        assertTrue(installer.abandonedSessions.contains(firstSession))

        // Retry is the install button itself: it starts a fresh session with no re-download and no stale code.
        val retried = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.INSTALLING, retried.state)
        assertEquals(null, retried.code)
        assertEquals(1, apkRequests.get())
        engine.onInstallEvent(
            InstallCallbackEvent.Failure(
                sessionId = installer.startedSessions.last(),
                status = 3,
                message = "Installation was cancelled.",
                isPackageCorruptOrIncompatible = false,
                code = UpdateErrorCode.INSTALL_CANCELLED,
            ),
        )

        // Retry via check -> immediately READY without re-downloading.
        val retrySnap = engine.request("check", serverBaseUrl)
        assertEquals(UpdateState.READY, retrySnap.state)
        assertEquals(null, retrySnap.code)
        assertEquals(1, apkRequests.get())

        // Attempt 2: corrupt/conflicting package failure -> error AND staging cleared!
        assertEquals(UpdateState.INSTALLING, engine.request("install", serverBaseUrl).state)
        val secondSession = installer.startedSessions.last()
        engine.onInstallEvent(
            InstallCallbackEvent.Failure(
                sessionId = secondSession,
                status = 5, // STATUS_FAILURE_CONFLICT
                message = "Update conflicts with installed package.",
                isPackageCorruptOrIncompatible = true,
                code = UpdateErrorCode.INSTALL_CONFLICT,
            ),
        )
        val conflictSnap = engine.request("status", serverBaseUrl)
        assertEquals(UpdateState.ERROR, conflictSnap.state)
        assertEquals(UpdateErrorCode.INSTALL_CONFLICT, conflictSnap.code)
        assertFalse(store.apkFile.exists())

        // Retry via check now requires fresh download (returns AVAILABLE, not READY).
        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
    }

    @Test
    fun cancelledInstallWithoutStagedApkIsAnErrorNotAReadyState() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)

        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)
        assertEquals(UpdateState.INSTALLING, engine.request("install", serverBaseUrl).state)
        store.clearAll()
        engine.onInstallEvent(
            InstallCallbackEvent.Failure(
                sessionId = installer.startedSessions.last(),
                status = 3,
                message = "Installation was cancelled.",
                isPackageCorruptOrIncompatible = false,
                code = UpdateErrorCode.INSTALL_CANCELLED,
            ),
        )
        val snap = engine.request("status", serverBaseUrl)
        assertEquals(UpdateState.ERROR, snap.state)
        assertEquals(UpdateErrorCode.INSTALL_CANCELLED, snap.code)
    }

    @Test
    fun failuresCarryAStableCodeInsteadOfRelyingOnEnglishText() {
        val engine = makeEngine()

        assertEquals(UpdateErrorCode.UNSUPPORTED_ACTION, engine.request("nope", serverBaseUrl).code)
        assertEquals(UpdateErrorCode.CHECK_FIRST, engine.request("download", serverBaseUrl).code)
        assertEquals(UpdateErrorCode.SERVER_URL, engine.request("check", "ftp://example.com").code)
        assertEquals(UpdateErrorCode.SIGNING_KEY, makeEngine(publicKey = "").request("check", serverBaseUrl).code)

        val json = engine.request("nope", serverBaseUrl).toJson()
        assertTrue(json.contains("\"code\":\"unsupportedAction\""))
        assertTrue(UpdateSnapshot(UpdateState.IDLE).toJson().contains("\"code\":null"))
    }

    @Test
    fun installFailureStatusesMapToCodesAndOnlyBadPackagesClearStaging() {
        fun code(status: Int) = AndroidApkPackageInstaller.describeInstallFailure(status, null)
        assertEquals(UpdateErrorCode.INSTALL_CANCELLED, code(3).code)
        assertEquals(UpdateErrorCode.INSTALL_BLOCKED, code(2).code)
        assertEquals(UpdateErrorCode.INSTALL_INVALID, code(4).code)
        assertEquals(UpdateErrorCode.INSTALL_CONFLICT, code(5).code)
        assertEquals(UpdateErrorCode.INSTALL_STORAGE, code(6).code)
        assertEquals(UpdateErrorCode.INSTALL_INCOMPATIBLE, code(7).code)
        assertEquals(UpdateErrorCode.INSTALL_TIMEOUT, code(8).code)
        assertEquals(UpdateErrorCode.INSTALL_FAILED, code(1).code)
        assertFalse(code(3).isPackageCorruptOrIncompatible)
        assertFalse(code(6).isPackageCorruptOrIncompatible)
        assertTrue(code(5).isPackageCorruptOrIncompatible)
        assertTrue(AndroidApkPackageInstaller.describeInstallFailure(1, " boom ").message.endsWith("boom"))
    }

    @Test
    fun signedDowngradeIsObsoleteAtInstall() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)
        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)
        setSignedRelease("1.6.4")
        store.manifestFile.writeBytes(manifestRouteBytes)
        store.signatureFile.writeBytes(sigRouteBytes)

        val result = engine.request("install", serverBaseUrl)
        assertEquals(UpdateErrorCode.STAGED_OBSOLETE, result.code)
        assertTrue(installer.startedSessions.isEmpty())
        assertFalse(store.apkFile.exists())
    }

    @Test
    fun invalidStagedSignatureHasManifestCodeAndClearsStaging() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)
        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)
        store.signatureFile.writeText("invalid")

        val result = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.ERROR, result.state)
        assertEquals(UpdateErrorCode.MANIFEST_INVALID, result.code)
        assertTrue(installer.startedSessions.isEmpty())
        assertFalse(store.apkFile.exists())
    }

    @Test
    fun offlineTamperingBeforeInstallIsRejectedAndCleared() {
        val installer = FakeInstaller(canInstall = true)
        val engine = makeEngine(installer = installer)

        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        assertEquals(UpdateState.READY, engine.request("download", serverBaseUrl).state)

        // Corrupt a single byte in the staged APK before tapping install.
        val tampered = store.apkFile.readBytes()
        tampered[0] = (tampered[0].toInt() xor 0xFF).toByte()
        store.apkFile.writeBytes(tampered)

        val installSnap = engine.request("install", serverBaseUrl)
        assertEquals(UpdateState.ERROR, installSnap.state)
        assertFalse(installSnap.code == UpdateErrorCode.MANIFEST_INVALID)
        assertTrue(installer.startedSessions.isEmpty())
        assertFalse(store.apkFile.exists())
    }

    @Test
    fun downloadCanBeCancelledMidStreamAndRetried() {
        val startedLatch = CountDownLatch(1)
        val releaseLatch = CountDownLatch(1)
        apkHandler = { ex ->
            ex.sendResponseHeaders(200, apkBytes.size.toLong())
            ex.responseBody.use { out ->
                out.write(apkBytes, 0, 16 * 1024)
                out.flush()
                startedLatch.countDown()
                releaseLatch.await(5, TimeUnit.SECONDS)
                try {
                    out.write(apkBytes, 16 * 1024, apkBytes.size - 16 * 1024)
                } catch (_: Exception) {
                }
            }
        }

        val asyncExecutor = Executors.newSingleThreadExecutor()
        try {
            val engine = makeEngine(executor = asyncExecutor)
            engine.request("check", serverBaseUrl)
            assertEquals(UpdateState.AVAILABLE, awaitState(engine, UpdateState.AVAILABLE).state)

            val dlStart = engine.request("download", serverBaseUrl)
            assertEquals(UpdateState.DOWNLOADING, dlStart.state)
            assertTrue("Download should begin streaming", startedLatch.await(5, TimeUnit.SECONDS))

            val cancelledSnap = engine.request("cancel", serverBaseUrl)
            assertEquals(UpdateState.AVAILABLE, cancelledSnap.state)
            assertEquals("1.7.0", cancelledSnap.version)
            releaseLatch.countDown()

            // Restore fast download handler and retry -> succeeds cleanly.
            apkHandler = null
            val retryDl = engine.request("download", serverBaseUrl)
            assertEquals(UpdateState.DOWNLOADING, retryDl.state)
            val ready = awaitState(engine, UpdateState.READY, UpdateState.ERROR)
            assertEquals(UpdateState.READY, ready.state)
            assertFalse(store.partFile.exists())
            assertTrue(store.apkFile.isFile)
        } finally {
            releaseLatch.countDown()
            asyncExecutor.shutdownNow()
        }
    }

    @Test
    fun rejectsBadSignatureAndHostileRedirectAndFollowsInScopeProxyRedirect() {
        // 1. Bad signature fails cleanly.
        sigRouteBytes = "not-a-valid-signature".toByteArray(StandardCharsets.UTF_8)
        val engine = makeEngine()
        val badSig = engine.request("check", serverBaseUrl)
        assertEquals(UpdateState.ERROR, badSig.state)
        assertNotNull(badSig.error)
        assertEquals(UpdateErrorCode.MANIFEST_INVALID, badSig.code)
        assertTrue(badSig.toJson().contains("\"code\":\"manifestInvalid\""))

        // 2. Hostile redirect off /v1/updates/ is refused.
        setSignedRelease("1.7.0")
        apkHandler = { ex ->
            ex.responseHeaders.add("Location", "https://evil.example/malware.apk")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        assertEquals(UpdateState.AVAILABLE, engine.request("check", serverBaseUrl).state)
        val hostileRedir = engine.request("download", serverBaseUrl)
        assertEquals(UpdateState.ERROR, hostileRedir.state)
        assertTrue(hostileRedir.error!!.contains("redirect", ignoreCase = true))

        // 3. Same-origin redirect within /v1/updates/ succeeds.
        apkHandler = { ex ->
            ex.responseHeaders.add("Location", "/v1/updates/redirect-target/Dingo-1.7.0-android-arm64-v8a.apk")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        val okRedir = engine.request("download", serverBaseUrl)
        assertEquals(UpdateState.READY, okRedir.state)
    }

    @Test
    fun rejectsMissingPublicKeyInvalidServerAndUnknownAction() {
        val noKeyEngine = makeEngine(publicKey = "")
        assertEquals(UpdateState.ERROR, noKeyEngine.request("check", serverBaseUrl).state)

        val engine = makeEngine()
        assertEquals(UpdateState.ERROR, engine.request("check", "http://insecure.example.com").state)
        assertEquals(UpdateState.ERROR, engine.request("bogus", serverBaseUrl).state)
        // Unknown action must not corrupt idle state.
        assertEquals(UpdateState.IDLE, engine.request("status", serverBaseUrl).state)
    }

    @Test
    fun currentVersionClearsStaleStagedFiles() {
        store.prepareDir()
        store.writeAtomic(store.apkFile, byteArrayOf(1, 2, 3))
        setSignedRelease("1.6.5")

        val engine = makeEngine()
        val snap = engine.request("check", serverBaseUrl)
        assertEquals(UpdateState.CURRENT, snap.state)
        assertEquals("1.6.5", snap.version)
        assertFalse(store.apkFile.exists())
    }
}
