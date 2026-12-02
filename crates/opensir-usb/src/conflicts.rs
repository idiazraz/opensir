use sysinfo::System;

const CONFLICT_KEYWORDS: &[(&str, &str)] = &[
    ("gamesir nexus", "GameSir Nexus"),
    ("hjc.gamesir.nexus", "GameSir Nexus"),
    ("gamesir connect", "GameSir Connect"),
    ("steam", "Steam"),
];

/// Returns human-readable names of running background apps that may intercept controller USB access.
pub fn detect_conflicting_apps() -> Vec<String> {
    let mut sys = System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let mut found = Vec::new();
    for process in sys.processes().values() {
        let name = process.name().to_string_lossy().to_ascii_lowercase();
        for &(needle, label) in CONFLICT_KEYWORDS {
            if name.contains(needle) && !found.iter().any(|x| x == label) {
                found.push(label.to_string());
            }
        }
    }
    found.sort();
    found
}
