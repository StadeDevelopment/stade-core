import dev.stade.core.SdkException
import dev.stade.core.StadeIdentity
import dev.stade.core.blake2b256
import dev.stade.core.verifyApplicationMessage

fun main() {
    StadeIdentity.generate().use { identity ->
        val message = "synthetic JVM smoke".encodeToByteArray()
        val signature = identity.signApplicationMessage(message)
        verifyApplicationMessage(identity.publicIdentity(), message, signature)
        try {
            verifyApplicationMessage(identity.publicIdentity(), "changed".encodeToByteArray(), signature)
            error("Invalid signature was accepted")
        } catch (_: SdkException) {
        }
    }

    val digest = blake2b256("abc".encodeToByteArray()).joinToString("") { "%02x".format(it) }
    check(digest == "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
    println("Stade Core Kotlin JVM smoke passed")
}
