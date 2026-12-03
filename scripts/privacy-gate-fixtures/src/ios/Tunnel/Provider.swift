import Foundation
import os

final class Provider {
    private let lock = OSAllocatedUnfairLock()
    private let preferences = PreferencesStore()

    func start() -> Data? {
        lock.withLock { preferences.load() }
    }
}
