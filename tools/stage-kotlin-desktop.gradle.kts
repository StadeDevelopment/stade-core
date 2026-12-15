import java.security.MessageDigest
import java.util.Properties

val stadeCoreRevision = extensions.extraProperties["desktopCoreRevision"] as String
val stadeCoreSdkDir = providers.gradleProperty("stadeCoreSdkDir")
    .orElse(rootProject.layout.projectDirectory.dir("../stade-core/target").asFile.absolutePath)
    .map { file(it) }
val stagedCoreBindings = stadeCoreSdkDir.map { it.resolve("generated/kotlin/dev/stade/core/stade_core_ffi.kt") }
val stageStadeCoreNative by tasks.registering {
    val library = stadeCoreSdkDir.map { it.resolve("release/${System.mapLibraryName("stade_core_ffi")}") }
    val manifest = stadeCoreSdkDir.map { it.resolve("kotlin-provenance.properties") }
    val loader = stadeCoreSdkDir.map { it.resolve("generated/kotlin/dev/stade/core/PackagedCoreNative.kt") }
    val packaged = layout.buildDirectory.dir("stadeCoreNativeResources")
    inputs.files(library, manifest, stagedCoreBindings, loader)
    inputs.property("stadeCoreRevision", stadeCoreRevision)
    outputs.dir(packaged)
    doLast {
        val provenance = Properties().apply { manifest.get().inputStream().use { load(it) } }
        check(provenance.getProperty("revision") == stadeCoreRevision) {
            "Unexpected Stade Core source revision"
        }
        check(provenance.getProperty("uniffi") == "0.31.0") { "Unexpected Stade Core UniFFI version" }
        fun sha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val length = input.read(buffer)
                    if (length < 0) break
                    digest.update(buffer, 0, length)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
        }
        check(sha256(stagedCoreBindings.get()) == provenance.getProperty("bindings_sha256")) {
            "Stade Core Kotlin bindings checksum mismatch"
        }
        check(sha256(loader.get()) == provenance.getProperty("loader_sha256")) {
            "Stade Core Kotlin loader checksum mismatch"
        }
        val source = library.get()
        val expected = provenance.getProperty("library_sha256")
        check(sha256(source) == expected) { "Stade Core native artifact checksum mismatch" }
        val destination = packaged.get().asFile.resolve("stade-core-native").apply { mkdirs() }
        val staged = source.copyTo(destination.resolve(source.name), overwrite = true)
        check(sha256(staged) == expected) { "Stade Core staged library checksum mismatch" }
        destination.resolve("sha256.txt").writeText(expected + "\n")
        manifest.get().copyTo(destination.resolve("provenance.properties"), overwrite = true)
    }
}
