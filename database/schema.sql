PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    package_name TEXT NOT NULL UNIQUE,
    mum_path TEXT NOT NULL,
    rule_id TEXT,
    category TEXT,
    visibility INTEGER DEFAULT 2,
    is_locked INTEGER DEFAULT 0,
    is_native_dism INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS package_dependencies (
    parent_package_id INTEGER NOT NULL,
    child_package_name TEXT NOT NULL,
    FOREIGN KEY (parent_package_id) REFERENCES packages(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    manifest_stem TEXT NOT NULL UNIQUE,
    assembly_name TEXT NOT NULL,
    manifest_path TEXT NOT NULL,
    payload_dir TEXT,
    ref_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS package_manifests (
    package_id INTEGER NOT NULL,
    manifest_stem TEXT NOT NULL,
    PRIMARY KEY (package_id, manifest_stem),
    FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS deployed_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    manifest_stem TEXT NOT NULL,
    target_path TEXT NOT NULL,
    FOREIGN KEY (manifest_stem) REFERENCES manifests(manifest_stem) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_packages_rule ON packages(rule_id);
CREATE INDEX IF NOT EXISTS idx_packages_nondism ON packages(is_native_dism, is_locked);
CREATE INDEX IF NOT EXISTS idx_pkg_deps_parent ON package_dependencies(parent_package_id);
CREATE INDEX IF NOT EXISTS idx_pkg_manifests_stem ON package_manifests(manifest_stem);
CREATE INDEX IF NOT EXISTS idx_manifests_asm ON manifests(assembly_name);
CREATE INDEX IF NOT EXISTS idx_deployed_manifest ON deployed_files(manifest_stem);
