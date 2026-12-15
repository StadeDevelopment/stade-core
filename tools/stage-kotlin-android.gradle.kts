import java.security.MessageDigest
import java.util.Properties

val stadeCoreSdkDir = providers.gradleProperty("stadeCoreSdkDir")
    .orElse(rootProject.layout.projectDirectory.dir("../stade-core/target").asFile.absolutePath)
    .map { file(it) }
val pinnedCoreRevision = extensions.extraProperties["androidCoreRevision"] as String
val requiredAbis = (extensions.extraProperties["androidCoreAbis"] as String).split(",")
val stageAndroidStadeCore by tasks.registering {
    val sdk = stadeCoreSdkDir.map { it.resolve("kotlin-android") }
    val bindings = stadeCoreSdkDir.map { it.resolve("generated/kotlin/dev/stade/core") }
    val output = layout.buildDirectory.dir("stadeCoreAndroidJni")
    inputs.dir(sdk)
    inputs.property("requiredAbis", requiredAbis)
    inputs.files(bindings.map { it.resolve("stade_core_ffi.kt") }, bindings.map { it.resolve("PackagedCoreNative.kt") })
    outputs.dir(output)
    doLast {
        val provenance = Properties().apply {
            sdk.get().resolve("provenance.properties").inputStream().use { load(it) }
        }
        check(provenance.getProperty("revision") == pinnedCoreRevision) {
            "Unexpected Android Stade Core source revision"
        }
        check(provenance.getProperty("uniffi") == "0.31.0" && provenance.getProperty("ndk") == "27.2.12479018")
        fun verify(file: File, field: String) {
            val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
            val actual = digest.joinToString("") { "%02x".format(it.toInt() and 255) }
            check(actual == provenance.getProperty(field)) { "Stade Core artifact hash mismatch for $field" }
        }
        verify(bindings.get().resolve("stade_core_ffi.kt"), "bindings_sha256")
        verify(bindings.get().resolve("PackagedCoreNative.kt"), "loader_sha256")
        val destination = output.get().asFile
        destination.listFiles().orEmpty().filter { it.name !in requiredAbis }.forEach { check(it.deleteRecursively()) }
        for (abi in requiredAbis) {
            val path = "$abi/libstade_core_ffi.so"
            val library = sdk.get().resolve("jniLibs/$path")
            verify(library, "${abi}_sha256")
            library.copyTo(output.get().asFile.resolve(path), overwrite = true)
        }
    }
}
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }.configureEach {
    dependsOn(stageAndroidStadeCore)
}
