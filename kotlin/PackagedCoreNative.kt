package dev.stade.core

import java.nio.file.Files
import java.security.MessageDigest

object PackagedCoreNative {
    private const val OVERRIDE = "uniffi.component.stade_core_ffi.libraryOverride"
    private const val RESOURCE_ROOT = "/stade-core-native"

    val loaded: Unit by lazy {
        val expected = PackagedCoreNative::class.java.getResourceAsStream("$RESOURCE_ROOT/sha256.txt")
            ?.bufferedReader(Charsets.US_ASCII)?.use { it.readText().trim() }
            ?: error("Stade Core native checksum missing")
        require(expected.matches(Regex("[0-9a-f]{64}")))
        val libraryName = System.mapLibraryName("stade_core_ffi")
        val input = PackagedCoreNative::class.java.getResourceAsStream("$RESOURCE_ROOT/$libraryName")
            ?: error("Stade Core native library missing")
        val directory = Files.createTempDirectory("stade-core-")
        val library = directory.resolve(libraryName)
        try {
            val hash = MessageDigest.getInstance("SHA-256")
            input.use { native ->
                Files.newOutputStream(library, java.nio.file.StandardOpenOption.CREATE_NEW).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val count = native.read(buffer)
                        if (count < 0) break
                        total += count
                        check(total <= 128L * 1024 * 1024)
                        hash.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                }
            }
            val actual = hash.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
            check(actual == expected) { "Stade Core native checksum mismatch" }
            System.load(library.toString())
            System.setProperty(OVERRIDE, library.toString())
            directory.toFile().deleteOnExit()
            library.toFile().deleteOnExit()
        } catch (failure: Throwable) {
            runCatching { Files.deleteIfExists(library) }.onFailure(failure::addSuppressed)
            runCatching { Files.deleteIfExists(directory) }.onFailure(failure::addSuppressed)
            throw failure
        }
    }
}
