import Foundation
import StadeCore

enum SmokeFailure: Error {
    case signatureMismatch
    case hashMismatch
    case acceptedInvalidSignature
}

func runCoreSmoke() throws {
    let identity = try StadeIdentity.generate()
    let message = Data("synthetic SDK smoke".utf8)
    let signature = try identity.signApplicationMessage(message: message)
    try verifyApplicationMessage(publicIdentity: identity.publicIdentity(), message: message, signature: signature)
    do {
        try verifyApplicationMessage(publicIdentity: identity.publicIdentity(), message: Data("changed".utf8), signature: signature)
        throw SmokeFailure.acceptedInvalidSignature
    } catch SdkError.BadSignature {
    }

    let digest = try blake2b256(message: Data("abc".utf8))
    guard digest.map({ String(format: "%02x", $0) }).joined() == "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319" else {
        throw SmokeFailure.hashMismatch
    }

}
