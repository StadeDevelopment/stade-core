package dev.stade.core.androidsmoke

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import android.os.Process
import dev.stade.core.SdkException
import dev.stade.core.StadeIdentity
import dev.stade.core.blake2b256
import dev.stade.core.verifyApplicationMessage

class SmokeRunner : Instrumentation() {
    private var phase: String? = null
    private var boundary: StoreBoundary? = null
    private var stage = "arguments"

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        phase = arguments?.getString("phase")
        boundary = StoreBoundary.entries.firstOrNull { it.name == arguments?.getString("boundary") }
        start()
    }

    override fun onStart() {
        val output = Bundle()
        try {
            stage = "open synthetic storage"
            val store = IdentityStore(targetContext)
            val fingerprint = targetContext.noBackupFilesDir.resolve("smoke-public-fingerprint")
            when (phase) {
                "crash" -> {
                    stage = "prepare real process interruption"
                    crashAt(checkNotNull(boundary))
                }
                "recover-crash" -> {
                    stage = "recover after process interruption"
                    recoverCrash(store, checkNotNull(boundary))
                    output.putString("smoke", "CRASH_RECOVERY_PASS")
                }
                "recovery" -> {
                    stage = "interrupted identity operations"
                    verifyRecovery()
                    stage = "concurrent identity operations"
                    verifyConcurrency()
                    output.putString("smoke", "RECOVERY_PASS")
                }
                "save" -> {
                    stage = "hash known empty vector"
                    val expected = "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
                    check(blake2b256(byteArrayOf()).joinToString("") { "%02x".format(it.toInt() and 255) } == expected)
                    stage = "generate and sign"
                    StadeIdentity.generate().use { identity ->
                        verifySigning(identity)
                        stage = "save synthetic identity"
                        store.save(identity)
                        output.putString("keystoreSecurityLevel", store.keySecurityLevel())
                        fingerprint.writeBytes(blake2b256(identity.publicIdentity()))
                    }
                    output.putString("smoke", "SAVED")
                }
                "restore" -> {
                    stage = "restore same identity"
                    store.open().use { identity ->
                        check(blake2b256(identity.publicIdentity()).contentEquals(fingerprint.readBytes()))
                        stage = "sign with restored identity"
                        verifySigning(identity)
                    }
                    stage = "delete synthetic identity"
                    store.delete()
                    check(fingerprint.delete())
                    stage = "reject deleted identity"
                    try {
                        store.open().use { error("Unexpected restored identity") }
                    } catch (_: IdentityNotFound) {
                    }
                    output.putString("smoke", "PASS")
                }
                "cleanup" -> {
                    stage = "remove synthetic artifacts"
                    store.delete()
                    check(!fingerprint.exists() || fingerprint.delete())
                    targetContext.noBackupFilesDir.resolve("smoke-crash-boundary").delete()
                    targetContext.noBackupFilesDir.resolve("smoke-crash-fingerprint").delete()
                    output.putString("smoke", "CLEAN")
                }
                else -> error("Unsupported phase")
            }
            output.putInt("pid", Process.myPid())
            finish(Activity.RESULT_OK, output)
        } catch (failure: Throwable) {
            output.putString("smoke", "FAIL")
            output.putString("stage", stage)
            output.putString("failureType", failure.javaClass.simpleName)
            finish(Activity.RESULT_CANCELED, output)
        }
    }

    private fun crashAt(boundary: StoreBoundary): Nothing {
        val store = IdentityStore(targetContext)
        store.delete()
        StadeIdentity.generate().use { original ->
            val deleting = boundary >= StoreBoundary.DELETE_INTENT
            if (deleting) store.save(original)
            writeCrashMarker("smoke-crash-fingerprint", blake2b256(original.publicIdentity()))
            val interrupted = IdentityStore(targetContext) { point ->
                if (point == boundary) {
                    writeCrashMarker("smoke-crash-boundary", boundary.name.encodeToByteArray())
                    Process.killProcess(Process.myPid())
                    error("Process termination returned")
                }
            }
            if (deleting) interrupted.delete() else interrupted.save(original)
        }
        error("Checkpoint not reached")
    }

    private fun recoverCrash(store: IdentityStore, boundary: StoreBoundary) {
        val root = targetContext.noBackupFilesDir
        val marker = root.resolve("smoke-crash-boundary")
        val fingerprint = root.resolve("smoke-crash-fingerprint")
        check(marker.readText() == boundary.name)
        if (boundary == StoreBoundary.RECORD_WRITTEN || boundary == StoreBoundary.DELETE_INTENT) {
            store.open().use { check(blake2b256(it.publicIdentity()).contentEquals(fingerprint.readBytes())) }
        } else {
            try {
                store.open().use { error("Unexpected record after process interruption") }
            } catch (_: IdentityNotFound) {
            }
        }
        store.delete()
        check(marker.delete())
        check(fingerprint.delete())
    }

    private fun writeCrashMarker(name: String, bytes: ByteArray) {
        targetContext.noBackupFilesDir.resolve(name).outputStream().use { stream ->
            stream.write(bytes)
            stream.fd.sync()
        }
    }

    private class InterruptedStore : Error()

    private fun verifyRecovery() {
        val store = IdentityStore(targetContext)
        for (boundary in StoreBoundary.entries) {
            store.delete()
            StadeIdentity.generate().use { original ->
                val deleting = boundary >= StoreBoundary.DELETE_INTENT
                if (deleting) store.save(original)
                val interrupted = IdentityStore(targetContext) { reached ->
                    if (reached == boundary) throw InterruptedStore()
                }
                try {
                    if (deleting) interrupted.delete() else interrupted.save(original)
                    error("Checkpoint not reached")
                } catch (_: InterruptedStore) {
                }
                val reopened = IdentityStore(targetContext)
                if (boundary == StoreBoundary.RECORD_WRITTEN || boundary == StoreBoundary.DELETE_INTENT) {
                    reopened.open().use { check(it.publicIdentity().contentEquals(original.publicIdentity())) }
                } else {
                    try {
                        reopened.open().use { error("Unexpected record") }
                    } catch (_: IdentityNotFound) {
                    }
                }
                reopened.delete()
            }
        }
    }

    private fun verifyConcurrency() {
        val first = IdentityStore(targetContext)
        val second = IdentityStore(targetContext)
        val written = java.util.concurrent.CountDownLatch(1)
        val proceed = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            StadeIdentity.generate().use { identity ->
                val save = executor.submit {
                    IdentityStore(targetContext) {
                        if (it == StoreBoundary.KEY_CREATED) {
                            written.countDown()
                            check(proceed.await(10, java.util.concurrent.TimeUnit.SECONDS))
                        }
                    }.save(identity)
                }
                check(written.await(10, java.util.concurrent.TimeUnit.SECONDS))
                val read = executor.submit<Boolean> {
                    second.open().use { it.publicIdentity().contentEquals(identity.publicIdentity()) }
                }
                proceed.countDown()
                save.get(10, java.util.concurrent.TimeUnit.SECONDS)
                check(read.get(10, java.util.concurrent.TimeUnit.SECONDS))
                first.delete()
            }
        } finally {
            proceed.countDown()
            executor.shutdownNow()
        }
    }

    private fun verifySigning(identity: StadeIdentity) {
        val message = "synthetic Android smoke".encodeToByteArray()
        val publicIdentity = identity.publicIdentity()
        val signature = identity.signApplicationMessage(message)
        verifyApplicationMessage(publicIdentity, message, signature)
        message[0] = (message[0].toInt() xor 1).toByte()
        try {
            verifyApplicationMessage(publicIdentity, message, signature)
            error("Modified message accepted")
        } catch (_: SdkException.BadSignature) {
        }
    }
}
