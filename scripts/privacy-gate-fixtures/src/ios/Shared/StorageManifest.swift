/// What the app stores, by kind (a fixture of the privacy gate).
enum StorageManifest {
    static let userDefaultsKeys: Set<String> = [
        "cuven.appearance", "NoticeShown", "PendingCredentialWipe", "Preferences", "PreferenceLog",
    ]
}
