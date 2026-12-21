package net.xvv.dingo.update

import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.concurrent.Executor
import java.util.concurrent.Executors

/**
 * Pure, testable state machine orchestrating Android in-app updates:
 * - Source policy selection (configured Dingo server proxy vs. direct official GitHub, no fallback)
 * - Signed manifest + Ed25519 verification (`nsh-updater` 0.10.0 trust semantics)
 * - Streaming APK download into app-private staging with live progress and cooperative cancellation
 * - Full APK verification (SHA-256, size, packageName, versionName, versionCode, signing cert)
 * - Offline re-verification before install handoff, permission flow, PackageInstaller commit, and
 *   install result / retry handling
 */
class UpdateEngine(
    private val publicKeyProvider: () -> String,
    private val store: ApkUpdateStore,
    private val transport: UpdateHttpTransport,
    private val inspector: ApkPackageInspector,
    private val installer: ApkPackageInstaller,
    private val executor: Executor = defaultExecutor(),
) {
    private val lock = Any()

    private var snapshot: UpdateSnapshot = UpdateSnapshot(state = UpdateState.IDLE)
    private var currentOpId: Long = 0L
    private var activeCancellation: UpdateCancellationToken? = null

    private var lastManifestBytes: ByteArray? = null
    private var lastSignatureBytes: ByteArray? = null
    private var pendingRelease: VerifiedRelease? = null
    private var activeSessionId: Int = -1
    private var awaitingInstallPermission: Boolean = false

    /**
     * Clean up any stale partial downloads or outdated staged APKs from a previous app version
     * (e.g., right after a successful update restart).
     */
    fun initializeCleanup() {
        executor.execute {
            try {
                store.clearPartial()
                cleanupStaleStagedApkIfObsolete()
            } catch (_: Exception) {
            }
        }
    }

    fun request(action: String, serverUrl: String): UpdateSnapshot {
        return when (action.trim()) {
            "status" -> handleStatus()
            "check" -> handleCheck(serverUrl)
            "download" -> handleDownload(serverUrl)
            "install" -> handleInstall(serverUrl)
            "cancel" -> handleCancel()
            else -> UpdateSnapshot(
                state = UpdateState.ERROR,
                error = "Unsupported update action: $action",
                code = UpdateErrorCode.UNSUPPORTED_ACTION,
            )
        }
    }

    fun onInstallEvent(event: InstallCallbackEvent) {
        when (event) {
            is InstallCallbackEvent.PendingUserAction -> {
                val shouldLaunch = synchronized(lock) {
                    event.sessionId == activeSessionId && snapshot.state == UpdateState.INSTALLING
                }
                if (!shouldLaunch) return
                try {
                    installer.launchUserConfirmation(event.confirmIntent)
                } catch (e: Exception) {
                    installer.abandonSession(event.sessionId)
                    synchronized(lock) {
                        if (event.sessionId == activeSessionId) {
                            activeSessionId = -1
                            snapshot = UpdateSnapshot(
                                state = UpdateState.ERROR,
                                version = pendingRelease?.version,
                                error = e.message ?: "Unable to launch system installer confirmation.",
                                notes = pendingRelease?.notes,
                                code = (e as? UpdateException)?.code ?: UpdateErrorCode.CONFIRM_LAUNCH,
                            )
                        }
                    }
                }
            }

            is InstallCallbackEvent.Success -> {
                synchronized(lock) {
                    if (event.sessionId != activeSessionId) return
                    activeSessionId = -1
                    awaitingInstallPermission = false
                    val installedVersion = pendingRelease?.version
                    pendingRelease = null
                    lastManifestBytes = null
                    lastSignatureBytes = null
                    snapshot = UpdateSnapshot(
                        state = UpdateState.CURRENT,
                        version = installedVersion,
                    )
                }
                try {
                    store.clearAll()
                } catch (_: Exception) {
                }
            }

            is InstallCallbackEvent.Failure -> {
                var clearStaged = false
                synchronized(lock) {
                    if (event.sessionId != activeSessionId) return
                    activeSessionId = -1
                    awaitingInstallPermission = false
                    clearStaged = event.isPackageCorruptOrIncompatible
                    val release = pendingRelease
                    val stagedApkSize = if (release != null && store.apkFile.isFile) store.apkFile.length().takeIf { it > 0L } else null
                    snapshot = if (event.code == UpdateErrorCode.INSTALL_CANCELLED && release != null && stagedApkSize != null) {
                        // The user turned the system installer down: not a failure. The verified APK stays staged and
                        // the install button is the retry; the code only lets the UI say so, in the user's language.
                        UpdateSnapshot(
                            state = UpdateState.READY,
                            version = release.version,
                            received = stagedApkSize,
                            total = stagedApkSize,
                            notes = release.notes,
                            code = UpdateErrorCode.INSTALL_CANCELLED,
                        )
                    } else {
                        UpdateSnapshot(
                            state = UpdateState.ERROR,
                            version = release?.version,
                            error = event.message,
                            notes = release?.notes,
                            code = event.code,
                        )
                    }
                }
                installer.abandonSession(event.sessionId)
                if (clearStaged) {
                    try {
                        store.clearAll()
                    } catch (_: Exception) {
                    }
                }
            }
        }
    }

    private fun handleStatus(): UpdateSnapshot {
        val checkPermissionRecovery = synchronized(lock) {
            awaitingInstallPermission && snapshot.state == UpdateState.ERROR && pendingRelease != null
        }
        if (checkPermissionRecovery && installer.canRequestPackageInstalls()) {
            val release = synchronized(lock) { pendingRelease }
            if (release != null && isStagedTripleValid(release)) {
                val apkSize = store.apkFile.length().takeIf { it > 0L }
                synchronized(lock) {
                    if (awaitingInstallPermission && pendingRelease == release) {
                        awaitingInstallPermission = false
                        snapshot = UpdateSnapshot(
                            state = UpdateState.READY,
                            version = release.version,
                            received = apkSize,
                            total = apkSize,
                            notes = release.notes,
                        )
                    }
                }
            }
        }
        return synchronized(lock) { snapshot }
    }

    private fun handleCheck(serverUrl: String): UpdateSnapshot {
        val publicKey = try {
            val key = publicKeyProvider()
            UpdateSignatureVerifier.decodePublicKey(key)
            key
        } catch (e: UpdateException) {
            return synchronized(lock) {
                if (isBusyState(snapshot.state)) return@synchronized snapshot
                UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = e.message ?: "Update signing key is not configured.",
                    code = UpdateErrorCode.SIGNING_KEY,
                )
            }
        }

        val policy = try {
            UpdateSourcePolicy.fromServerUrl(serverUrl)
        } catch (e: UpdateException) {
            return synchronized(lock) {
                if (isBusyState(snapshot.state)) return@synchronized snapshot
                UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = e.message ?: "Configured server URL cannot serve updates.",
                    code = UpdateErrorCode.SERVER_URL,
                )
            }
        }

        val opId: Long
        val cancellation = UpdateCancellationToken()
        synchronized(lock) {
            if (isBusyState(snapshot.state)) {
                return snapshot
            }
            awaitingInstallPermission = false
            currentOpId += 1
            opId = currentOpId
            activeCancellation = cancellation
            snapshot = UpdateSnapshot(state = UpdateState.CHECKING)
        }

        executor.execute {
            runCheckWorker(opId, publicKey, policy, cancellation)
        }
        return synchronized(lock) { snapshot }
    }

    private fun runCheckWorker(
        opId: Long,
        publicKey: String,
        policy: UpdateSourcePolicy,
        cancellation: UpdateCancellationToken,
    ) {
        try {
            val installed = inspector.inspectInstalledApp()
            val manifestBytes = transport.getBytes(
                url = policy.manifestUrl,
                policy = policy,
                maxBytes = UpdateManifestVerifier.MAX_MANIFEST_BYTES,
                cancellation = cancellation,
            )
            val signatureBytes = transport.getBytes(
                url = policy.signatureUrl,
                policy = policy,
                maxBytes = UpdateManifestVerifier.MAX_SIGNATURE_BYTES,
                cancellation = cancellation,
            )
            val release = UpdateManifestVerifier.verifySignedManifest(
                publicKeyBase64 = publicKey,
                expectedAppId = installed.packageName,
                installedVersionName = installed.versionName,
                sourcePolicy = policy,
                manifestBytes = manifestBytes,
                signatureBytes = signatureBytes,
            )

            if (release == null) {
                try {
                    store.clearAll()
                } catch (_: Exception) {
                }
                synchronized(lock) {
                    if (opId != currentOpId) return
                    activeCancellation = null
                    lastManifestBytes = null
                    lastSignatureBytes = null
                    pendingRelease = null
                    snapshot = UpdateSnapshot(
                        state = UpdateState.CURRENT,
                        version = normalizeDisplayVersion(installed.versionName),
                    )
                }
                return
            }

            // If this exact signed release is already staged & fully verified on disk, move
            // straight to READY so the user does not have to re-download on retry.
            val alreadyReady = isStagedTripleMatching(manifestBytes, signatureBytes, release)
            val apkSize = if (alreadyReady) store.apkFile.length().takeIf { it > 0L } else null

            synchronized(lock) {
                if (opId != currentOpId) return
                activeCancellation = null
                lastManifestBytes = manifestBytes
                lastSignatureBytes = signatureBytes
                pendingRelease = release
                snapshot = if (alreadyReady) {
                    UpdateSnapshot(
                        state = UpdateState.READY,
                        version = release.version,
                        received = apkSize,
                        total = apkSize,
                        notes = release.notes,
                    )
                } else {
                    UpdateSnapshot(
                        state = UpdateState.AVAILABLE,
                        version = release.version,
                        notes = release.notes,
                    )
                }
            }
        } catch (_: UpdateCancelledException) {
            synchronized(lock) {
                if (opId == currentOpId) {
                    activeCancellation = null
                    snapshot = UpdateSnapshot(state = UpdateState.IDLE)
                }
            }
        } catch (e: Exception) {
            synchronized(lock) {
                if (opId != currentOpId) return
                activeCancellation = null
                snapshot = e.toErrorSnapshot()
            }
        }
    }

    private fun handleDownload(serverUrl: String): UpdateSnapshot {
        val publicKey = try {
            val key = publicKeyProvider()
            UpdateSignatureVerifier.decodePublicKey(key)
            key
        } catch (e: UpdateException) {
            return UpdateSnapshot(
                state = UpdateState.ERROR,
                error = e.message ?: "Update signing key is not configured.",
                code = UpdateErrorCode.SIGNING_KEY,
            )
        }

        val policy = try {
            UpdateSourcePolicy.fromServerUrl(serverUrl)
        } catch (e: UpdateException) {
            return synchronized(lock) {
                if (isBusyState(snapshot.state)) return@synchronized snapshot
                snapshot = UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = e.message ?: "Configured server URL cannot serve updates.",
                    code = UpdateErrorCode.SERVER_URL,
                )
                snapshot
            }
        }

        val manifestBytes: ByteArray
        val signatureBytes: ByteArray
        val opId: Long
        val cancellation = UpdateCancellationToken()

        synchronized(lock) {
            if (snapshot.state == UpdateState.DOWNLOADING ||
                snapshot.state == UpdateState.CHECKING ||
                snapshot.state == UpdateState.INSTALLING
            ) {
                return snapshot
            }
            if (snapshot.state == UpdateState.READY) {
                return snapshot
            }
            val m = lastManifestBytes
            val s = lastSignatureBytes
            val r = pendingRelease
            if (m == null || s == null || r == null) {
                snapshot = UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = "Check for updates before downloading.",
                    code = UpdateErrorCode.CHECK_FIRST,
                )
                return snapshot
            }
            manifestBytes = m
            signatureBytes = s

            // Re-verify the manifest against the current serverUrl policy before starting the
            // download, so a server switch never downloads from the wrong source.
            val installed = try {
                inspector.inspectInstalledApp()
            } catch (e: Exception) {
                snapshot = e.toErrorSnapshot()
                return snapshot
            }
            val verifiedRelease = try {
                UpdateManifestVerifier.verifySignedManifest(
                    publicKeyBase64 = publicKey,
                    expectedAppId = installed.packageName,
                    installedVersionName = installed.versionName,
                    sourcePolicy = policy,
                    manifestBytes = manifestBytes,
                    signatureBytes = signatureBytes,
                )
            } catch (e: Exception) {
                snapshot = UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = e.message ?: "Signed update manifest verification failed.",
                    code = UpdateErrorCode.MANIFEST_INVALID,
                )
                return snapshot
            }
            if (verifiedRelease == null) {
                pendingRelease = null
                snapshot = UpdateSnapshot(
                    state = UpdateState.CURRENT,
                    version = normalizeDisplayVersion(installed.versionName),
                )
                return snapshot
            }

            pendingRelease = verifiedRelease
            awaitingInstallPermission = false
            currentOpId += 1
            opId = currentOpId
            activeCancellation = cancellation
            snapshot = UpdateSnapshot(
                state = UpdateState.DOWNLOADING,
                version = verifiedRelease.version,
                received = 0L,
                total = verifiedRelease.size,
                notes = verifiedRelease.notes,
            )
        }

        val releaseToDownload = synchronized(lock) { pendingRelease!! }
        executor.execute {
            runDownloadWorker(opId, releaseToDownload, manifestBytes, signatureBytes, policy, cancellation)
        }
        return synchronized(lock) { snapshot }
    }

    private fun runDownloadWorker(
        opId: Long,
        release: VerifiedRelease,
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
        policy: UpdateSourcePolicy,
        cancellation: UpdateCancellationToken,
    ) {
        try {
            store.prepareDir()

            if (isStagedTripleMatching(manifestBytes, signatureBytes, release)) {
                val apkSize = store.apkFile.length().takeIf { it > 0L }
                synchronized(lock) {
                    if (opId != currentOpId) return
                    activeCancellation = null
                    snapshot = UpdateSnapshot(
                        state = UpdateState.READY,
                        version = release.version,
                        received = apkSize,
                        total = apkSize,
                        notes = release.notes,
                    )
                }
                return
            }

            store.clearAll()
            val maxBytes = release.size?.coerceAtMost(UpdateManifestVerifier.MAX_APK_BYTES)
                ?: UpdateManifestVerifier.MAX_APK_BYTES

            val digest = MessageDigest.getInstance("SHA-256")
            var writtenBytes = 0L

            FileOutputStream(store.partFile).use { fos ->
                val hashingOut = object : java.io.OutputStream() {
                    override fun write(b: Int) {
                        val single = byteArrayOf(b.toByte())
                        write(single, 0, 1)
                    }

                    override fun write(b: ByteArray, off: Int, len: Int) {
                        digest.update(b, off, len)
                        fos.write(b, off, len)
                    }
                }
                writtenBytes = transport.downloadToStream(
                    url = release.downloadUrl,
                    policy = policy,
                    maxBytes = maxBytes,
                    output = hashingOut,
                    cancellation = cancellation,
                ) { received, headerTotal ->
                    val effectiveTotal = release.size ?: headerTotal
                    synchronized(lock) {
                        if (opId == currentOpId && snapshot.state == UpdateState.DOWNLOADING) {
                            snapshot = snapshot.copy(
                                received = received,
                                total = effectiveTotal,
                            )
                        }
                    }
                }
                fos.flush()
                fos.fd.sync()
            }

            cancellation.throwIfCancelled()

            if (writtenBytes <= 0L) {
                throw UpdateException("Downloaded update package is empty.", code = UpdateErrorCode.DOWNLOAD_EMPTY)
            }
            if (release.size != null && writtenBytes != release.size) {
                throw UpdateException(
                    "Downloaded update size ($writtenBytes bytes) does not match manifest (${release.size} bytes).",
                    code = UpdateErrorCode.DOWNLOAD_SIZE,
                )
            }
            val streamSha = bytesToHex(digest.digest())
            if (!ApkFileVerifier.constantTimeEquals(streamSha, release.sha256Hex)) {
                throw UpdateException("Downloaded APK SHA-256 does not match the signed manifest.", code = UpdateErrorCode.DOWNLOAD_HASH)
            }

            // Full verification of the downloaded APK before committing it to staged ready state:
            // SHA-256, size, packageName, versionName, versionCode, and signing certificate match.
            ApkFileVerifier.verifyDownloadedApk(store.partFile, release, inspector)

            cancellation.throwIfCancelled()

            store.commitPartToApk()
            store.writeAtomic(store.manifestFile, manifestBytes)
            store.writeAtomic(store.signatureFile, signatureBytes)

            synchronized(lock) {
                if (opId != currentOpId) return
                activeCancellation = null
                snapshot = UpdateSnapshot(
                    state = UpdateState.READY,
                    version = release.version,
                    received = writtenBytes,
                    total = writtenBytes,
                    notes = release.notes,
                )
            }
        } catch (_: UpdateCancelledException) {
            store.clearPartial()
            synchronized(lock) {
                if (opId == currentOpId) {
                    activeCancellation = null
                    val r = pendingRelease
                    snapshot = if (r != null) {
                        UpdateSnapshot(
                            state = UpdateState.AVAILABLE,
                            version = r.version,
                            notes = r.notes,
                        )
                    } else {
                        UpdateSnapshot(state = UpdateState.IDLE)
                    }
                }
            }
        } catch (e: Exception) {
            store.clearPartial()
            synchronized(lock) {
                if (opId != currentOpId) return
                activeCancellation = null
                snapshot = e.toErrorSnapshot(version = release.version, notes = release.notes)
            }
        }
    }

    private fun handleInstall(serverUrl: String): UpdateSnapshot {
        val publicKey = try {
            val key = publicKeyProvider()
            UpdateSignatureVerifier.decodePublicKey(key)
            key
        } catch (e: UpdateException) {
            return UpdateSnapshot(
                state = UpdateState.ERROR,
                error = e.message ?: "Update signing key is not configured.",
                code = UpdateErrorCode.SIGNING_KEY,
            )
        }

        val policy = try {
            UpdateSourcePolicy.fromServerUrl(serverUrl)
        } catch (e: UpdateException) {
            return synchronized(lock) {
                if (isBusyState(snapshot.state)) return@synchronized snapshot
                snapshot = UpdateSnapshot(
                    state = UpdateState.ERROR,
                    error = e.message ?: "Configured server URL cannot serve updates.",
                    code = UpdateErrorCode.SERVER_URL,
                )
                snapshot
            }
        }

        synchronized(lock) {
            if (snapshot.state == UpdateState.INSTALLING ||
                snapshot.state == UpdateState.CHECKING ||
                snapshot.state == UpdateState.DOWNLOADING
            ) {
                return snapshot
            }
        }

        // Offline re-verification of the entire staged triple BEFORE touching PackageInstaller.
        val verifiedRelease: VerifiedRelease
        val installed: ApkMetadata
        try {
            installed = inspector.inspectInstalledApp()
            val stagedManifest = store.readStagedBytes(store.manifestFile, UpdateManifestVerifier.MAX_MANIFEST_BYTES)
                ?: throw UpdateException("No downloaded update is ready to install.", code = UpdateErrorCode.STAGED_MISSING)
            val stagedSig = store.readStagedBytes(store.signatureFile, UpdateManifestVerifier.MAX_SIGNATURE_BYTES)
                ?: throw UpdateException("Staged update signature is missing.", code = UpdateErrorCode.STAGED_MISSING)
            val release = UpdateManifestVerifier.verifySignedManifest(
                publicKeyBase64 = publicKey,
                expectedAppId = installed.packageName,
                installedVersionName = installed.versionName,
                sourcePolicy = policy,
                manifestBytes = stagedManifest,
                signatureBytes = stagedSig,
            ) ?: throw UpdateException("Staged update is no longer newer than the installed app.", code = UpdateErrorCode.STAGED_OBSOLETE)

            ApkFileVerifier.verifyDownloadedApk(store.apkFile, release, inspector)
            verifiedRelease = release
        } catch (e: Exception) {
            try {
                store.clearAll()
            } catch (_: Exception) {
            }
            return synchronized(lock) {
                awaitingInstallPermission = false
                snapshot = e.toErrorSnapshot(version = pendingRelease?.version, notes = pendingRelease?.notes)
                snapshot
            }
        }

        // Request unknown-app-sources permission via Android Settings when not yet granted.
        if (!installer.canRequestPackageInstalls()) {
            val opened = installer.openUnknownAppSourcesSettings()
            val msg = if (opened) {
                "Allow Dingo to install updates in system settings, then return to install."
            } else {
                "Permission to install unknown apps is required. Enable it in system settings and try again."
            }
            val code = if (opened) UpdateErrorCode.PERMISSION_OPENED else UpdateErrorCode.PERMISSION_REQUIRED
            return synchronized(lock) {
                pendingRelease = verifiedRelease
                awaitingInstallPermission = true
                snapshot = UpdateSnapshot(
                    state = UpdateState.ERROR,
                    version = verifiedRelease.version,
                    error = msg,
                    notes = verifiedRelease.notes,
                    code = code,
                )
                snapshot
            }
        }

        val opId: Long
        synchronized(lock) {
            pendingRelease = verifiedRelease
            awaitingInstallPermission = false
            currentOpId += 1
            opId = currentOpId
            snapshot = UpdateSnapshot(
                state = UpdateState.INSTALLING,
                version = verifiedRelease.version,
                notes = verifiedRelease.notes,
            )
        }

        executor.execute {
            runInstallWorker(opId, verifiedRelease, installed.packageName)
        }
        return synchronized(lock) { snapshot }
    }

    private fun runInstallWorker(
        opId: Long,
        release: VerifiedRelease,
        expectedPackageName: String,
    ) {
        try {
            installer.startInstallSession(store.apkFile, expectedPackageName) { sessionId ->
                synchronized(lock) {
                    if (opId != currentOpId) {
                        throw UpdateCancelledException("Install cancelled before session commit.")
                    }
                    activeSessionId = sessionId
                }
            }
        } catch (_: UpdateCancelledException) {
            // Cancelled before commit; handleCancel() already updated state.
        } catch (e: Exception) {
            synchronized(lock) {
                if (opId != currentOpId) return
                activeSessionId = -1
                snapshot = e.toErrorSnapshot(version = release.version, notes = release.notes)
            }
        }
    }

    private fun handleCancel(): UpdateSnapshot {
        val tokenToCancel: UpdateCancellationToken?
        val sessionToAbandon: Int
        val nextSnapshot: UpdateSnapshot

        synchronized(lock) {
            when (snapshot.state) {
                UpdateState.DOWNLOADING -> {
                    currentOpId += 1
                    tokenToCancel = activeCancellation
                    activeCancellation = null
                    sessionToAbandon = -1
                    val r = pendingRelease
                    nextSnapshot = if (r != null) {
                        UpdateSnapshot(
                            state = UpdateState.AVAILABLE,
                            version = r.version,
                            notes = r.notes,
                        )
                    } else {
                        UpdateSnapshot(state = UpdateState.IDLE)
                    }
                    snapshot = nextSnapshot
                }
                UpdateState.CHECKING -> {
                    currentOpId += 1
                    tokenToCancel = activeCancellation
                    activeCancellation = null
                    sessionToAbandon = -1
                    nextSnapshot = UpdateSnapshot(state = UpdateState.IDLE)
                    snapshot = nextSnapshot
                }
                UpdateState.INSTALLING -> {
                    currentOpId += 1
                    tokenToCancel = null
                    sessionToAbandon = activeSessionId
                    activeSessionId = -1
                    val r = pendingRelease
                    val apkSize = if (r != null && store.apkFile.isFile) store.apkFile.length().takeIf { it > 0L } else null
                    nextSnapshot = if (r != null && apkSize != null) {
                        UpdateSnapshot(
                            state = UpdateState.READY,
                            version = r.version,
                            received = apkSize,
                            total = apkSize,
                            notes = r.notes,
                        )
                    } else {
                        UpdateSnapshot(state = UpdateState.IDLE)
                    }
                    snapshot = nextSnapshot
                }
                else -> {
                    return snapshot
                }
            }
        }

        tokenToCancel?.cancel()
        store.clearPartial()
        if (sessionToAbandon >= 0) {
            installer.abandonSession(sessionToAbandon)
        }
        return nextSnapshot
    }

    private fun isStagedTripleMatching(
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
        release: VerifiedRelease,
    ): Boolean {
        return try {
            val stagedManifest = store.readStagedBytes(store.manifestFile, UpdateManifestVerifier.MAX_MANIFEST_BYTES)
                ?: return false
            val stagedSig = store.readStagedBytes(store.signatureFile, UpdateManifestVerifier.MAX_SIGNATURE_BYTES)
                ?: return false
            if (!stagedManifest.contentEquals(manifestBytes) || !stagedSig.contentEquals(signatureBytes)) {
                return false
            }
            ApkFileVerifier.verifyDownloadedApk(store.apkFile, release, inspector)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun isStagedTripleValid(release: VerifiedRelease): Boolean {
        return try {
            ApkFileVerifier.verifyDownloadedApk(store.apkFile, release, inspector)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun cleanupStaleStagedApkIfObsolete() {
        val stagedManifest = store.readStagedBytes(store.manifestFile, UpdateManifestVerifier.MAX_MANIFEST_BYTES) ?: return
        val stagedSig = store.readStagedBytes(store.signatureFile, UpdateManifestVerifier.MAX_SIGNATURE_BYTES) ?: return
        val publicKey = publicKeyProvider().trim()
        if (publicKey.isEmpty()) return
        val installed = inspector.inspectInstalledApp()
        if (UpdateManifestVerifier.isStagedManifestObsoleteOrInvalid(
                publicKeyBase64 = publicKey,
                expectedAppId = installed.packageName,
                installedVersionName = installed.versionName,
                manifestBytes = stagedManifest,
                signatureBytes = stagedSig,
            )
        ) {
            store.clearAll()
        }
    }

    private fun isBusyState(state: UpdateState): Boolean =
        state == UpdateState.CHECKING || state == UpdateState.DOWNLOADING || state == UpdateState.INSTALLING

    private fun normalizeDisplayVersion(versionName: String): String =
        versionName.trim().removeSuffix("-debug").removeSuffix("-ci-unsigned")

    companion object {
        private fun defaultExecutor(): Executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "dingo-apk-update").apply { isDaemon = true }
        }
    }
}
