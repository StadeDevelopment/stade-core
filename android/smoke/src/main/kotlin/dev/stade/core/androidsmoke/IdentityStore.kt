package dev.stade.core.androidsmoke

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import dev.stade.core.StadeIdentity
import dev.stade.core.blake2b256
import dev.stade.core.migrateIdentityRecordV1
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

internal class IdentityNotFound : Exception()

internal class IncompleteIdentityRecord(val state: RecordState) : Exception()

internal enum class RecordState {
    EMPTY, COMPLETE, ALIAS_ONLY, FILE_ONLY
}

internal enum class StoreBoundary {
    CREATE_INTENT, KEY_CREATED, RECORD_WRITTEN, DELETE_INTENT, KEY_DELETED, RECORD_DELETED
}

internal class InvalidStoreJournal : Exception()

internal class InvalidIdentityRecord : Exception()

internal class IdentityStore(
    context: Context,
    private val checkpoint: (StoreBoundary) -> Unit = {}
) {
    private val alias = "${context.packageName}.synthetic-identity.v1"
    private val binding = alias.encodeToByteArray()
    private val recordFile = context.noBackupFilesDir.resolve("identity-v1")
    private val file = AtomicFile(recordFile)
    private val journalFile = context.noBackupFilesDir.resolve("identity-v1.operation")
    private val journal = AtomicFile(journalFile)
    private val lockFile = context.noBackupFilesDir.resolve("identity-v1.lock")
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun save(identity: StadeIdentity) = withStoreLock {
        recover()
        when (val state = recordState()) {
            RecordState.EMPTY -> Unit
            RecordState.COMPLETE -> error("Identity already exists")
            else -> throw IncompleteIdentityRecord(state)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        val contentKey = ByteArray(32)
        SecureRandom().nextBytes(contentKey)
        try {
            writeIntent(CREATING)
            checkpoint(StoreBoundary.CREATE_INTENT)
            val key = generator.generateKey()
            checkpoint(StoreBoundary.KEY_CREATED)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(binding)
            val wrappedKey = cipher.doFinal(contentKey)
            val record = identity.exportEncryptedRecord(contentKey, binding)
            val digest = blake2b256(identity.publicIdentity())
            check(cipher.iv.size == NONCE_SIZE && wrappedKey.size == WRAPPED_SIZE && record.size == RECORD_SIZE)
            write(file, byteArrayOf(VERSION) + cipher.iv + wrappedKey + digest + record)
            checkpoint(StoreBoundary.RECORD_WRITTEN)
            clearIntent()
        } finally {
            contentKey.fill(0)
        }
    }

    fun open(): StadeIdentity = withStoreLock {
        recover()
        openRecord()
    }

    private fun openRecord(): StadeIdentity {
        when (val state = recordState()) {
            RecordState.EMPTY -> throw IdentityNotFound()
            RecordState.COMPLETE -> Unit
            else -> throw IncompleteIdentityRecord(state)
        }
        val key = keys.getKey(alias, null) as? SecretKey ?: error("Missing storage key")
        val bytes = file.openRead().use { input ->
            val version = input.read()
            val extra = when (version) {
                1 -> 0
                2 -> DIGEST_SIZE
                else -> throw InvalidIdentityRecord()
            }
            val buffer = ByteArray(1 + NONCE_SIZE + WRAPPED_SIZE + RECORD_SIZE + extra)
            buffer[0] = version.toByte()
            java.io.DataInputStream(input).readFully(buffer, 1, buffer.size - 1)
            if (input.read() != -1) throw InvalidIdentityRecord()
            buffer
        }
        val wrappedOffset = 1 + NONCE_SIZE
        val recordOffset = wrappedOffset + WRAPPED_SIZE
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 1, NONCE_SIZE))
        cipher.updateAAD(binding)
        val contentKey = cipher.doFinal(bytes, wrappedOffset, WRAPPED_SIZE)
        try {
            if (bytes[0] == 1.toByte()) {
                val migrated = migrateIdentityRecordV1(bytes.copyOfRange(recordOffset, bytes.size), contentKey, binding)
                val identity = StadeIdentity.openEncryptedRecord(
                    migrated.encryptedRecord, contentKey, binding, migrated.publicDigest
                )
                try {
                    write(file, byteArrayOf(VERSION) + bytes.copyOfRange(1, recordOffset) +
                        migrated.publicDigest + migrated.encryptedRecord)
                    return identity
                } catch (failure: Throwable) {
                    identity.close()
                    throw failure
                }
            }
            val digestEnd = recordOffset + DIGEST_SIZE
            return StadeIdentity.openEncryptedRecord(
                bytes.copyOfRange(digestEnd, bytes.size), contentKey, binding,
                bytes.copyOfRange(recordOffset, digestEnd)
            )
        } finally {
            contentKey.fill(0)
        }
    }

    fun delete() = withStoreLock {
        recover()
        when (val state = recordState()) {
            RecordState.EMPTY -> return@withStoreLock
            RecordState.COMPLETE -> Unit
            else -> throw IncompleteIdentityRecord(state)
        }
        writeIntent(DELETING)
        checkpoint(StoreBoundary.DELETE_INTENT)
        removeKey()
        checkpoint(StoreBoundary.KEY_DELETED)
        removeRecord()
        checkpoint(StoreBoundary.RECORD_DELETED)
        clearIntent()
    }

    fun keySecurityLevel(): String = withStoreLock {
        recover()
        val key = keys.getKey(alias, null) as? SecretKey ?: throw IdentityNotFound()
        val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
        val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trusted-environment"
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "unknown-secure"
                else -> "unknown"
            }
        } else {
            if (info.isInsideSecureHardware) "hardware-level-unspecified" else "not-reported-hardware"
        }
    }

    private fun recover() {
        if (!committed(journalFile)) return
        val intent = journal.openRead().use { input ->
            val value = input.read()
            if (input.read() != -1) throw InvalidStoreJournal()
            value
        }
        when (intent) {
            CREATING -> when (val state = recordState()) {
                RecordState.COMPLETE -> openRecord().close()
                RecordState.ALIAS_ONLY -> {
                    removeKey()
                    removeRecord()
                }
                RecordState.EMPTY -> removeRecord()
                RecordState.FILE_ONLY -> throw IncompleteIdentityRecord(state)
            }
            DELETING -> if (!keys.containsAlias(alias)) removeRecord()
            else -> throw InvalidStoreJournal()
        }
        clearIntent()
    }

    private fun removeKey() {
        keys.deleteEntry(alias)
        check(!keys.containsAlias(alias))
    }

    private fun removeRecord() {
        file.delete()
        check(!committed(recordFile) && !recordFile.resolveSibling("identity-v1.new").exists())
    }

    private fun writeIntent(intent: Int) = write(journal, byteArrayOf(intent.toByte()))

    private fun clearIntent() {
        journal.delete()
        check(!committed(journalFile))
    }

    private fun write(target: AtomicFile, bytes: ByteArray) {
        val output = target.startWrite()
        try {
            output.write(bytes)
            target.finishWrite(output)
        } catch (failure: Exception) {
            runCatching { target.failWrite(output) }.onFailure(failure::addSuppressed)
            throw failure
        }
        check(target.openRead().use { input ->
            val actual = ByteArray(bytes.size)
            java.io.DataInputStream(input).readFully(actual)
            actual.contentEquals(bytes) && input.read() == -1
        })
    }

    private fun <T> withStoreLock(operation: () -> T): T = synchronized(processLock) {
        RandomAccessFile(lockFile, "rw").use { handle ->
            handle.channel.lock().use { operation() }
        }
    }

    private fun recordState(): RecordState {
        val hasAlias = keys.containsAlias(alias)
        val hasRecord = committed(recordFile)
        return when {
            hasAlias && hasRecord -> RecordState.COMPLETE
            hasAlias -> RecordState.ALIAS_ONLY
            hasRecord -> RecordState.FILE_ONLY
            else -> RecordState.EMPTY
        }
    }

    private fun committed(path: java.io.File): Boolean =
        path.exists() || path.resolveSibling("${path.name}.bak").exists()

    private companion object {
        val processLock = Any()
        const val CREATING = 1
        const val DELETING = 2
        const val VERSION: Byte = 2
        const val DIGEST_SIZE = 32
        const val NONCE_SIZE = 12
        const val WRAPPED_SIZE = 48
        const val RECORD_SIZE = 105
    }
}
