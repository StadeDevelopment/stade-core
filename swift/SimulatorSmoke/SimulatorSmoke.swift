import Foundation
import OSLog
import StadeCore
import SwiftUI

private enum SimulatorSmokeError: Error {
    case restoredIdentityMismatch
    case deletedIdentityStillAccessible
    case cleanupFailed(check: String, cleanup: String)
}

@main
struct SimulatorSmoke: App {
    var body: some Scene {
        WindowGroup {
            SmokeView()
        }
    }
}

private struct SmokeView: View {
    @StateObject private var smoke = SmokeRun()

    var body: some View {
        Text(smoke.status)
            .multilineTextAlignment(.center)
            .padding()
            .task { smoke.start() }
    }
}

@MainActor
private final class SmokeRun: ObservableObject {
    @Published private(set) var status = "Stade Core smoke running"
    private var started = false
    private static let logger = Logger(subsystem: "dev.stade.core.sdk-smoke", category: "smoke")

    func start() {
        guard !started else { return }
        started = true
        status = Self.runSmoke()
    }

    private static func runSmoke() -> String {
        var stage = "prepare results"
        var resultURL: URL?
        var diagnosticsURL: URL?

        func advance(_ next: String) {
            stage = next
            logger.notice("Running: \(next, privacy: .public)")
            if let diagnosticsURL {
                do {
                    try next.write(to: diagnosticsURL, atomically: true, encoding: .utf8)
                } catch {
                    logger.error("Could not write diagnostic stage: \(String(describing: error), privacy: .public)")
                }
            }
        }

        do {
            let manager = FileManager.default
            let documents = try manager.url(for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let result = documents.appendingPathComponent("stade-core-smoke.txt")
            if manager.fileExists(atPath: result.path) {
                try manager.removeItem(at: result)
            }
            resultURL = result
            diagnosticsURL = documents.appendingPathComponent("stade-core-smoke-diagnostics.txt")
            advance("cryptographic smoke")
            try runCoreSmoke()
            try runKeychainSmoke(advance: advance)
            advance("write final result")
            try "PASS".write(to: result, atomically: true, encoding: .utf8)
            logger.notice("All smoke checks passed")
            return "PASS"
        } catch {
            let failure = "FAIL [\(stage)]: \(error)"
            logger.error("\(failure, privacy: .public)")
            do {
                if let resultURL {
                    try failure.write(to: resultURL, atomically: true, encoding: .utf8)
                }
            } catch {
                logger.error("Could not write smoke result: \(String(describing: error), privacy: .public)")
            }
            return failure
        }
    }

    private static func runKeychainSmoke(advance: (String) -> Void) throws {
        advance("generate synthetic Keychain identity")
        let identity = try StadeIdentity.generate()
        advance("save synthetic identity to Keychain")
        let storageID = try identity.saveToKeychain()

        do {
            advance("restore synthetic identity from Keychain")
            let restored = try StadeIdentity.openKeychain(storageId: storageID)
            guard identity.staDeskId() == restored.staDeskId(),
                  identity.publicIdentity() == restored.publicIdentity() else {
                throw SimulatorSmokeError.restoredIdentityMismatch
            }
            let message = Data("synthetic Keychain smoke".utf8)
            let signature = try restored.signApplicationMessage(message: message)
            try verifyApplicationMessage(publicIdentity: identity.publicIdentity(), message: message, signature: signature)
        } catch let checkFailure {
            do {
                try identity.deleteFromKeychain()
            } catch let cleanupFailure {
                throw SimulatorSmokeError.cleanupFailed(
                    check: String(describing: checkFailure), cleanup: String(describing: cleanupFailure)
                )
            }
            throw checkFailure
        }

        advance("delete synthetic Keychain identity")
        try identity.deleteFromKeychain()
        advance("confirm deleted identity is unavailable")
        do {
            _ = try StadeIdentity.openKeychain(storageId: storageID)
            throw SimulatorSmokeError.deletedIdentityStillAccessible
        } catch SdkError.StoredIdentityNotFound {
        }
    }
}
