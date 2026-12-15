import Foundation
import XCTest
import StadeCore

final class StadeCoreTests: XCTestCase {
    func testOpaqueIdentitySignsAndVerifies() throws {
        let identity = try StadeIdentity.generate()
        let message = Data("synthetic message".utf8)
        let signature = try identity.signApplicationMessage(message: message)
        try verifyApplicationMessage(publicIdentity: identity.publicIdentity(), message: message, signature: signature)
        XCTAssertThrowsError(try verifyApplicationMessage(
            publicIdentity: identity.publicIdentity(), message: Data("changed".utf8), signature: signature
        )) { error in
            XCTAssertTrue(error is SdkError)
        }
    }

    func testHashAndTypedErrors() throws {
        let digest = try blake2b256(message: Data("abc".utf8))
        XCTAssertEqual(digest.map { String(format: "%02x", $0) }.joined(), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
        XCTAssertThrowsError(try verifyApplicationMessage(publicIdentity: Data(), message: Data(), signature: Data())) { error in
            XCTAssertTrue(error is SdkError)
        }
    }
}
