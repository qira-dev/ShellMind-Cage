use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use smc_core::traits::DeltaKind;
use smc_core::{FileDelta, Result, RewindReport, SmcError, SmcPaths, SnapshotBackend, SnapshotId};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
static SNAP_SEQ: AtomicU64 = AtomicU64::new(1);

fn validate_snapshot_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(SmcError::Policy(format!(
            "invalid snapshot id '{id}': must contain only [A-Za-z0-9._-] without path traversal"
        )));
    }
    Ok(())
}

fn validate_rel_path(rel: &str) -> Result<()> {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(SmcError::Policy(format!(
            "invalid snapshot relative path '{rel}': escapes workspace"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub blake3: String,
    pub size: u64,
    pub unix_mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub id: String,
    pub label: String,
    pub created_unix_ms: u128,
    pub files: BTreeMap<String, FileEntry>,
}

#[derive(Debug, Clone)]
pub struct TimeTravelStore {
    root: PathBuf,
}

impl TimeTravelStore {
    pub fn open(workspace: &Path) -> Result<Self> {
        let root = SmcPaths::workspace_snapshots_dir(workspace);
        fs::create_dir_all(root.join("objects"))?;
        fs::create_dir_all(root.join("manifests"))?;
        Ok(Self { root })
    }

    #[must_use]
    pub fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    #[must_use]
    pub fn manifests_dir(&self) -> PathBuf {
        self.root.join("manifests")
    }

    pub fn load_manifest(&self, id: &SnapshotId) -> Result<SnapshotManifest> {
        validate_snapshot_id(&id.0)?;
        let path = self.manifests_dir().join(format!("{}.json", id.0));
        let raw = fs::read_to_string(&path)
            .map_err(|e| SmcError::Runtime(format!("snapshot '{}' not found: {e}", id.0)))?;
        serde_json::from_str(&raw)
            .map_err(|e| SmcError::Runtime(format!("corrupt manifest '{}': {e}", id.0)))
    }

    pub fn list_manifests(&self) -> Result<Vec<SnapshotManifest>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.manifests_dir())? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(m) = serde_json::from_str::<SnapshotManifest>(&raw) {
                        out.push(m);
                    }
                }
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.created_unix_ms));
        Ok(out)
    }

    pub fn latest_id(&self) -> Result<SnapshotId> {
        self.list_manifests()?
            .into_iter()
            .next()
            .map(|m| SnapshotId(m.id))
            .ok_or_else(|| SmcError::Runtime("no snapshots found in workspace".into()))
    }

    pub fn diff_against_workspace(
        &self,
        workspace: &Path,
        id: &SnapshotId,
    ) -> Result<Vec<FileDelta>> {
        let manifest = self.load_manifest(id)?;
        let current = scan_workspace_hashes(workspace)?;
        Ok(compute_deltas(&manifest.files, &current))
    }

    /// Prune old manifests beyond `max_snapshots` AND garbage-collect unreferenced BLAKE3 blobs.
    pub fn prune(&self, max_snapshots: usize) -> Result<usize> {
        let manifests = self.list_manifests()?;
        if manifests.len() <= max_snapshots {
            return Ok(0);
        }
        let mut removed = 0usize;
        for m in manifests.iter().skip(max_snapshots) {
            let path = self.manifests_dir().join(format!("{}.json", m.id));
            if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        let _ = self.gc_unreferenced_blobs();
        Ok(removed)
    }

    /// Remove BLAKE3 object blobs not referenced by any surviving manifest.
    pub fn gc_unreferenced_blobs(&self) -> Result<usize> {
        let mut live_hashes = HashSet::new();
        for m in self.list_manifests()? {
            for entry in m.files.into_values() {
                live_hashes.insert(entry.blake3);
            }
        }
        let mut deleted = 0usize;
        for entry in fs::read_dir(self.objects_dir())? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if !live_hashes.contains(name) && fs::remove_file(&path).is_ok() {
                        deleted += 1;
                    }
                }
            }
        }
        Ok(deleted)
    }
}

impl SnapshotBackend for TimeTravelStore {
    fn snapshot(&self, workspace: &Path, label: &str) -> Result<SnapshotId> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!("snap-{now_ms}-{:x}-{seq}", std::process::id());
        let mut files = BTreeMap::new();

        for rel in walk_workspace_files(workspace) {
            let abs = workspace.join(&rel);
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if meta.file_type().is_symlink() || meta.len() > MAX_SNAPSHOT_FILE_BYTES {
                continue;
            }
            let bytes = fs::read(&abs)?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            let obj_path = self.objects_dir().join(&hash);
            if !obj_path.exists() {
                fs::write(&obj_path, &bytes)?;
            }
            let unix_mode = file_unix_mode(&abs);
            files.insert(
                normalize_rel(&rel),
                FileEntry {
                    blake3: hash,
                    size: bytes.len() as u64,
                    unix_mode,
                },
            );
        }

        let manifest = SnapshotManifest {
            id: id.clone(),
            label: label.to_string(),
            created_unix_ms: now_ms,
            files,
        };
        let manifest_path = self.manifests_dir().join(format!("{id}.json"));
        let encoded = serde_json::to_string_pretty(&manifest)
            .map_err(|e| SmcError::Runtime(format!("manifest encode failed: {e}")))?;
        fs::write(manifest_path, encoded)?;

        Ok(SnapshotId(id))
    }

    fn rewind(&self, workspace: &Path, id: &SnapshotId) -> Result<RewindReport> {
        let started = Instant::now();
        let manifest = self.load_manifest(id)?;

        // 0. Pre-verify ALL manifest relative paths and object blobs exist BEFORE mutating the workspace!
        for (rel_key, entry) in &manifest.files {
            validate_rel_path(rel_key)?;
            validate_snapshot_id(&entry.blake3)?;
            let obj_path = self.objects_dir().join(&entry.blake3);
            if !obj_path.is_file() {
                return Err(SmcError::Runtime(format!(
                    "aborting rewind: missing blob '{}' for '{}' (workspace left untouched)",
                    entry.blake3, rel_key
                )));
            }
        }

        // Automatic pre-rewind safety backup if workspace currently differs from target
        if !manifest.label.starts_with("pre-rewind:") {
            if let Ok(deltas) = self.diff_against_workspace(workspace, id) {
                if !deltas.is_empty() {
                    let _ = self.snapshot(workspace, &format!("pre-rewind:{}", id.0));
                }
            }
        }

        let current_files = walk_workspace_files(workspace);
        let mut restored_files = 0usize;
        let mut removed_files = 0usize;

        // 1. Restore modified or deleted files from the verified BLAKE3 object store
        for (rel_key, entry) in &manifest.files {
            let abs = workspace.join(rel_key);
            let needs_restore = match fs::read(&abs) {
                Ok(existing) => blake3::hash(&existing).to_hex().as_str() != entry.blake3,
                Err(_) => true,
            };
            if needs_restore {
                if let Some(parent) = abs.parent() {
                    fs::create_dir_all(parent)?;
                }
                let obj_path = self.objects_dir().join(&entry.blake3);
                fs::copy(&obj_path, &abs).map_err(|e| {
                    SmcError::Runtime(format!(
                        "missing blob '{}' for '{}': {e}",
                        entry.blake3, rel_key
                    ))
                })?;
                restore_unix_mode(&abs, entry.unix_mode);
                restored_files += 1;
            }
        }

        // 2. Remove tracked (non-ignored) files that did not exist in the target snapshot
        for rel in current_files {
            let key = normalize_rel(&rel);
            if !manifest.files.contains_key(&key) {
                let abs = workspace.join(&rel);
                if fs::remove_file(&abs).is_ok() {
                    removed_files += 1;
                }
            }
        }

        prune_empty_dirs(workspace);

        Ok(RewindReport {
            snapshot_id: id.clone(),
            restored_files,
            removed_files,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    fn diff(&self, from: &SnapshotId, to: &SnapshotId) -> Result<Vec<FileDelta>> {
        let a = self.load_manifest(from)?;
        let b = self.load_manifest(to)?;
        let map_b: BTreeMap<String, String> =
            b.files.into_iter().map(|(k, v)| (k, v.blake3)).collect();
        Ok(compute_deltas(&a.files, &map_b))
    }
}

fn compute_deltas(
    before: &BTreeMap<String, FileEntry>,
    after: &BTreeMap<String, String>,
) -> Vec<FileDelta> {
    let mut deltas = Vec::new();
    for (path, entry) in before {
        match after.get(path) {
            None => deltas.push(FileDelta {
                path: PathBuf::from(path),
                kind: DeltaKind::Deleted,
                blake3_before: Some(entry.blake3.clone()),
                blake3_after: None,
            }),
            Some(h) if h != &entry.blake3 => deltas.push(FileDelta {
                path: PathBuf::from(path),
                kind: DeltaKind::Modified,
                blake3_before: Some(entry.blake3.clone()),
                blake3_after: Some(h.clone()),
            }),
            Some(_) => {}
        }
    }
    for (path, hash) in after {
        if !before.contains_key(path) {
            deltas.push(FileDelta {
                path: PathBuf::from(path),
                kind: DeltaKind::Added,
                blake3_before: None,
                blake3_after: Some(hash.clone()),
            });
        }
    }
    deltas
}

fn scan_workspace_hashes(workspace: &Path) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for rel in walk_workspace_files(workspace) {
        let abs = workspace.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if meta.file_type().is_symlink() || meta.len() > MAX_SNAPSHOT_FILE_BYTES {
            continue;
        }
        let bytes = fs::read(&abs)?;
        map.insert(
            normalize_rel(&rel),
            blake3::hash(&bytes).to_hex().to_string(),
        );
    }
    Ok(map)
}

fn is_ignored_dir(name: &str) -> bool {
    matches!(
        name,
        ".smc"
            | ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".next"
            | ".nuxt"
            | "dist"
            | "build"
    )
}

fn load_gitignore_matcher(workspace: &Path) -> Option<GlobSet> {
    let gi = workspace.join(".gitignore");
    let raw = fs::read_to_string(gi).ok()?;
    let mut builder = GlobSetBuilder::new();
    let mut count = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let clean = trimmed.trim_start_matches('/');
        let patterns = if clean.ends_with('/') {
            let dir = clean.trim_end_matches('/');
            vec![
                dir.to_string(),
                format!("{dir}/**"),
                format!("**/{dir}"),
                format!("**/{dir}/**"),
            ]
        } else if clean.contains('/') {
            vec![clean.to_string(), format!("{clean}/**")]
        } else {
            vec![
                clean.to_string(),
                format!("**/{clean}"),
                format!("**/{clean}/**"),
            ]
        };
        for p in patterns {
            if let Ok(g) = Glob::new(&p) {
                builder.add(g);
                count += 1;
            }
        }
    }
    if count == 0 {
        None
    } else {
        builder.build().ok()
    }
}

fn walk_workspace_files(workspace: &Path) -> Vec<PathBuf> {
    let gitignore = load_gitignore_matcher(workspace);
    let mut out = Vec::new();
    for entry in WalkDir::new(workspace)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    if is_ignored_dir(name) {
                        return false;
                    }
                }
            }
            if let (Some(ref gi), Ok(rel)) = (&gitignore, e.path().strip_prefix(workspace)) {
                let norm = normalize_rel(rel);
                if gi.is_match(&norm) {
                    return false;
                }
            }
            true
        })
        .flatten()
    {
        if entry.file_type().is_file() && !entry.file_type().is_symlink() {
            if let Ok(rel) = entry.path().strip_prefix(workspace) {
                out.push(rel.to_path_buf());
            }
        }
    }
    out
}

fn prune_empty_dirs(workspace: &Path) {
    let gitignore = load_gitignore_matcher(workspace);
    let mut dirs: Vec<PathBuf> = WalkDir::new(workspace)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() && e.file_name().to_str().is_some_and(is_ignored_dir) {
                return false;
            }
            if let (Some(ref gi), Ok(rel)) = (&gitignore, e.path().strip_prefix(workspace)) {
                if gi.is_match(normalize_rel(rel)) {
                    return false;
                }
            }
            true
        })
        .flatten()
        .filter(|e| e.depth() > 0 && e.file_type().is_dir())
        .map(|e| e.path().to_path_buf())
        .collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(&d);
    }
}

fn normalize_rel(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

#[cfg(unix)]
fn file_unix_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn file_unix_mode(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn restore_unix_mode(path: &Path, mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(m) = mode {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(m));
    }
}

#[cfg(not(unix))]
fn restore_unix_mode(_path: &Path, _mode: Option<u32>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_and_rewind_restores_120_files_and_sqlite_cleanly() {
        let ws = std::env::temp_dir().join(format!("smc_tt_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("src")).unwrap();

        for i in 0..120 {
            fs::write(
                ws.join(format!("src/file_{i:03}.rs")),
                format!("// v1 {i}\n"),
            )
            .unwrap();
        }
        fs::write(ws.join("app.sqlite"), b"SQLite format 3\0v1-data").unwrap();
        fs::write(ws.join("app.sqlite-wal"), b"WAL-v1").unwrap();

        let store = TimeTravelStore::open(&ws).unwrap();
        let snap1 = store.snapshot(&ws, "initial").unwrap();

        for i in 0..40 {
            fs::write(
                ws.join(format!("src/file_{i:03}.rs")),
                format!("// CORRUPTED {i}\n"),
            )
            .unwrap();
        }
        for i in 40..70 {
            fs::remove_file(ws.join(format!("src/file_{i:03}.rs"))).unwrap();
        }
        for i in 0..25 {
            fs::write(ws.join(format!("rogue_{i}.tmp")), "rogue").unwrap();
        }
        fs::write(ws.join("app.sqlite"), b"DROPPED_TABLES").unwrap();

        let report = store.rewind(&ws, &snap1).unwrap();
        assert_eq!(report.restored_files, 71);
        assert_eq!(report.removed_files, 25);

        // Verify pre-rewind safety backup was automatically created
        let manifests = store.list_manifests().unwrap();
        assert!(manifests.iter().any(|m| m.label.starts_with("pre-rewind:")));

        for i in 0..120 {
            let content = fs::read_to_string(ws.join(format!("src/file_{i:03}.rs"))).unwrap();
            assert_eq!(content, format!("// v1 {i}\n"));
        }
        assert_eq!(
            fs::read(ws.join("app.sqlite")).unwrap(),
            b"SQLite format 3\0v1-data"
        );
        assert!(!ws.join("rogue_0.tmp").exists());

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn gitignore_skip_and_blob_gc_work_cleanly() {
        let ws = std::env::temp_dir().join(format!("smc_tt_gi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join("target")).unwrap();
        fs::write(ws.join(".gitignore"), "*.log\nscratch/\n").unwrap();
        fs::write(ws.join("target/build.o"), b"ignored-target").unwrap();
        fs::write(ws.join("debug.log"), b"ignored-log").unwrap();
        fs::write(ws.join("main.rs"), b"v1").unwrap();

        let store = TimeTravelStore::open(&ws).unwrap();
        let s1 = store.snapshot(&ws, "s1").unwrap();
        let m1 = store.load_manifest(&s1).unwrap();
        assert!(!m1.files.contains_key("debug.log"));
        assert!(!m1.files.contains_key("target/build.o"));
        assert!(m1.files.contains_key("main.rs"));

        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(ws.join("main.rs"), b"v2-unique-blob").unwrap();
        let _s2 = store.snapshot(&ws, "s2").unwrap();

        // Prune to 1 snapshot -> blob for "v1" must be garbage-collected!
        let removed = store.prune(1).unwrap();
        assert_eq!(removed, 1);
        let v1_hash = blake3::hash(b"v1").to_hex().to_string();
        assert!(
            !store.objects_dir().join(&v1_hash).exists(),
            "orphan blob should have been GC'd"
        );
        // Ignored files must survive rewind untouched
        assert!(ws.join("target/build.o").exists());
        assert!(ws.join("debug.log").exists());

        let _ = fs::remove_dir_all(&ws);
    }
}
