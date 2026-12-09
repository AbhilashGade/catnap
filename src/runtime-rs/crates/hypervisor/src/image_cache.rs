//! Cached, unmodified ext4 base images for process-backed hypervisors.
//!
//! Guest-specific files are deliberately kept out of the cache key. A cache
//! hit therefore copies only the base image and applies all `GuestFile`s to the
//! private destination image.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};
use tempfile::Builder;

use crate::{Error, GuestFile, Result};

const MIB: u64 = 1024 * 1024;
const MIN_IMAGE_BYTES: u64 = 64 * MIB;
const IMAGE_EXTRA_BYTES: u64 = 16 * MIB;
const EXT4_BYTES_PER_INODE: u64 = 16 * 1024;
const DEFAULT_CACHE_MAX_BYTES: u64 = 1024 * MIB;
const FINGERPRINT_SALT: &[u8] = b"catnap ext4 metadata fingerprint\0version 1\0";
// debugfs source_file() uses an 8192-byte fgets buffer, including the newline
// and trailing NUL. Longer lines could otherwise be executed as two commands.
const DEBUGFS_MAX_COMMAND_BYTES: usize = 8190;
const READ_BACKEND: &str = "image-cache";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CacheStatus {
    Built,
    Hit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SourceFingerprint {
    hash: String,
    used_bytes: u64,
    file_count: u64,
    image_bytes: u64,
}

#[derive(Debug)]
struct InjectionPlan {
    guest_path: String,
    missing_parents: Vec<String>,
}

/// Builds or reuses a base image, clones it to `destination`, and injects all
/// guest-specific files into that private clone.
pub(super) fn write_cached_image(
    backend: &'static str,
    source: &Path,
    destination: &Path,
    files: &[GuestFile],
) -> Result<CacheStatus> {
    let cache_dir = cache_directory(backend)?;
    let max_bytes = cache_max_bytes(backend, std::env::var_os("CATNAP_IMAGE_CACHE_MAX_BYTES"))?;
    write_cached_image_at(backend, source, destination, files, &cache_dir, max_bytes)
}

fn write_cached_image_at(
    backend: &'static str,
    source: &Path,
    destination: &Path,
    files: &[GuestFile],
    cache_dir: &Path,
    max_bytes: u64,
) -> Result<CacheStatus> {
    // Validate every host-side component before doing any expensive image work.
    // In particular, none of these checks follows a source-tree symlink.
    let plans = validate_guest_files(backend, source, files)?;
    let before = fingerprint_source(backend, source)?;
    create_private_cache_dir(backend, cache_dir)?;
    let base = cache_dir.join(format!("{}.ext4", before.hash));

    let status = match fs::symlink_metadata(&base) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            refresh_cache_mtime(backend, &base)?;
            clone_image(backend, &base, destination)?;
            CacheStatus::Hit
        }
        Ok(_) => {
            return Err(backend_error(
                backend,
                format!("cache entry {} is not a regular file", base.display()),
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            build_and_publish_base(backend, source, &before, cache_dir, &base)?;
            // Clone before pruning: a deliberately tiny cap is allowed to
            // remove even the entry just published, but must not break this VM.
            clone_image(backend, &base, destination)?;
            prune_cache(backend, cache_dir, max_bytes)?;
            CacheStatus::Built
        }
        Err(err) => {
            return Err(backend_error(
                backend,
                format!("inspecting cache entry {} failed: {err}", base.display()),
            ));
        }
    };

    inject_guest_files(backend, destination, files, &plans)?;
    Ok(status)
}

/// Reads one regular guest file without mounting the image. Both relative paths
/// and absolute image-local paths are accepted; parent traversal is not.
pub(super) fn read_image_text(image: &Path, guest_path: &str) -> Result<Option<String>> {
    let guest_path = normalize_guest_path(READ_BACKEND, guest_path, true)?;
    let quoted = quote_debugfs_argument(READ_BACKEND, guest_path.as_bytes())?;
    let request = [b"cat ".as_slice(), quoted.as_slice()].concat();
    let request = OsStr::from_bytes(&request);
    let output = Command::new("debugfs")
        .arg("-R")
        .arg(request)
        .arg("--")
        .arg(image)
        .output()
        .map_err(|err| {
            backend_error(
                READ_BACKEND,
                format!("running debugfs to read {guest_path} failed: {err}"),
            )
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut missing = false;
    let mut unexpected = Vec::new();
    for line in useful_stderr_lines(&stderr) {
        if is_version_chatter(line) {
            continue;
        }
        if is_missing_file_line(line, &guest_path) {
            missing = true;
        } else {
            unexpected.push(line);
        }
    }
    if !output.status.success() || !unexpected.is_empty() || (missing && !output.stdout.is_empty())
    {
        return Err(debugfs_failure(
            READ_BACKEND,
            "reading guest file",
            &output,
            &unexpected,
        ));
    }
    if missing {
        return Ok(None);
    }
    let text = String::from_utf8(output.stdout).map_err(|err| {
        backend_error(
            READ_BACKEND,
            format!("guest file {guest_path} is not valid UTF-8: {err}"),
        )
    })?;
    Ok(Some(text.trim().to_string()))
}

fn backend_error(backend: &'static str, message: String) -> Error {
    Error::Backend { backend, message }
}

fn cache_directory(backend: &'static str) -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("CATNAP_IMAGE_CACHE") {
        if path.is_empty() {
            return Err(backend_error(
                backend,
                "CATNAP_IMAGE_CACHE must not be empty".to_string(),
            ));
        }
        return Ok(PathBuf::from(path));
    }
    if let Some(home) = std::env::var_os("CATNAP_HOME") {
        if home.is_empty() {
            return Err(backend_error(
                backend,
                "CATNAP_HOME must not be empty".to_string(),
            ));
        }
        return Ok(PathBuf::from(home).join("image-cache"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| {
        backend_error(
            backend,
            "HOME is unset; set CATNAP_IMAGE_CACHE or CATNAP_HOME".to_string(),
        )
    })?;
    if home.is_empty() {
        return Err(backend_error(backend, "HOME must not be empty".to_string()));
    }
    Ok(PathBuf::from(home).join(".catnap").join("image-cache"))
}

fn cache_max_bytes(backend: &'static str, value: Option<OsString>) -> Result<u64> {
    let Some(value) = value else {
        return Ok(DEFAULT_CACHE_MAX_BYTES);
    };
    let text = value.to_str().ok_or_else(|| {
        backend_error(
            backend,
            "CATNAP_IMAGE_CACHE_MAX_BYTES is not valid UTF-8".to_string(),
        )
    })?;
    text.parse::<u64>().map_err(|err| {
        backend_error(
            backend,
            format!("invalid CATNAP_IMAGE_CACHE_MAX_BYTES value {text:?}: {err}"),
        )
    })
}

fn create_private_cache_dir(backend: &'static str, path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path).map_err(|err| {
        backend_error(
            backend,
            format!(
                "creating image cache directory {} failed: {err}",
                path.display()
            ),
        )
    })?;
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        backend_error(
            backend,
            format!(
                "inspecting image cache directory {} failed: {err}",
                path.display()
            ),
        )
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(backend_error(
            backend,
            format!(
                "image cache path {} is not a real directory",
                path.display()
            ),
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
        backend_error(
            backend,
            format!(
                "making image cache directory {} private failed: {err}",
                path.display()
            ),
        )
    })
}

fn fingerprint_source(backend: &'static str, source: &Path) -> Result<SourceFingerprint> {
    let root_metadata = fs::symlink_metadata(source).map_err(|err| {
        backend_error(
            backend,
            format!("inspecting rootfs {} failed: {err}", source.display()),
        )
    })?;
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        return Err(backend_error(
            backend,
            format!("rootfs {} is not a real directory", source.display()),
        ));
    }

    let mut pending = vec![(source.to_path_buf(), PathBuf::new())];
    let mut records = Vec::<Vec<u8>>::new();
    let mut used_bytes = 0_u64;
    let mut file_count = 0_u64;
    while let Some((host_path, relative_path)) = pending.pop() {
        let metadata = fs::symlink_metadata(&host_path).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "fingerprinting rootfs entry {} failed: {err}",
                    host_path.display()
                ),
            )
        })?;
        file_count = file_count.checked_add(1).ok_or_else(|| {
            backend_error(backend, "rootfs file count overflowed u64".to_string())
        })?;
        if metadata.is_file() {
            used_bytes = used_bytes.checked_add(metadata.len()).ok_or_else(|| {
                backend_error(backend, "rootfs byte count overflowed u64".to_string())
            })?;
        }

        let link_target = if metadata.file_type().is_symlink() {
            Some(fs::read_link(&host_path).map_err(|err| {
                backend_error(
                    backend,
                    format!(
                        "reading rootfs symlink {} failed: {err}",
                        host_path.display()
                    ),
                )
            })?)
        } else {
            None
        };
        records.push(fingerprint_record(
            relative_path.as_os_str().as_bytes(),
            &metadata,
            link_target.as_deref(),
        ));

        if metadata.is_dir() {
            let entries = fs::read_dir(&host_path).map_err(|err| {
                backend_error(
                    backend,
                    format!(
                        "reading rootfs directory {} failed: {err}",
                        host_path.display()
                    ),
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    backend_error(
                        backend,
                        format!(
                            "reading an entry in rootfs directory {} failed: {err}",
                            host_path.display()
                        ),
                    )
                })?;
                pending.push((entry.path(), relative_path.join(entry.file_name())));
            }
        }
    }

    // Directory iteration order must never affect cache identity.
    records.sort();
    let image_bytes = image_size_bytes(backend, used_bytes, file_count)?;
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_SALT);
    for record in records {
        hasher.update((record.len() as u64).to_be_bytes());
        hasher.update(record);
    }
    // The measurement is part of the versioned identity so changes to the
    // sizing formula cannot accidentally reuse an image made with another size.
    hasher.update(b"measured-image-v1\0");
    hasher.update(used_bytes.to_be_bytes());
    hasher.update(file_count.to_be_bytes());
    hasher.update(image_bytes.to_be_bytes());
    let hash = format!("{:x}", hasher.finalize());
    Ok(SourceFingerprint {
        hash,
        used_bytes,
        file_count,
        image_bytes,
    })
}

fn fingerprint_record(path: &[u8], metadata: &Metadata, link_target: Option<&Path>) -> Vec<u8> {
    let file_type = metadata.file_type();
    let kind = if file_type.is_file() {
        1_u8
    } else if file_type.is_dir() {
        2_u8
    } else if file_type.is_symlink() {
        3_u8
    } else {
        // The complete mode below still distinguishes device nodes, FIFOs, and
        // sockets; this tag merely makes the record's type explicit.
        0_u8
    };
    let mut record = Vec::new();
    record.extend_from_slice(&(path.len() as u64).to_be_bytes());
    record.extend_from_slice(path);
    record.push(kind);
    record.extend_from_slice(&metadata.mode().to_be_bytes());
    record.extend_from_slice(&metadata.uid().to_be_bytes());
    record.extend_from_slice(&metadata.gid().to_be_bytes());
    record.extend_from_slice(&metadata.size().to_be_bytes());
    record.extend_from_slice(&metadata.mtime().to_be_bytes());
    record.extend_from_slice(&metadata.mtime_nsec().to_be_bytes());
    if let Some(target) = link_target {
        let target = target.as_os_str().as_bytes();
        record.extend_from_slice(&(target.len() as u64).to_be_bytes());
        record.extend_from_slice(target);
    }
    record
}

/// Must remain identical to the process backend's established image sizing.
fn image_size_bytes(backend: &'static str, used_bytes: u64, file_count: u64) -> Result<u64> {
    let overflow = || {
        backend_error(
            backend,
            "rootfs is too large to size an ext4 image".to_string(),
        )
    };
    let used = (used_bytes as u128)
        .checked_add(
            (file_count as u128)
                .checked_mul(EXT4_BYTES_PER_INODE as u128)
                .ok_or_else(overflow)?,
        )
        .ok_or_else(overflow)?;
    let headroom = used.checked_add(3).ok_or_else(overflow)? / 4;
    let required = used
        .checked_add(headroom)
        .and_then(|bytes| bytes.checked_add(IMAGE_EXTRA_BYTES as u128))
        .ok_or_else(overflow)?;
    let rounded =
        required.checked_add(MIB as u128 - 1).ok_or_else(overflow)? / MIB as u128 * MIB as u128;
    u64::try_from(rounded.max(MIN_IMAGE_BYTES as u128)).map_err(|_| overflow())
}

fn build_and_publish_base(
    backend: &'static str,
    source: &Path,
    before: &SourceFingerprint,
    cache_dir: &Path,
    base: &Path,
) -> Result<()> {
    let mut temporary = Builder::new()
        .prefix(".catnap-build-")
        .suffix(".tmp")
        .tempfile_in(cache_dir)
        .map_err(|err| {
            backend_error(
                backend,
                format!(
                    "creating temporary image in {} failed: {err}",
                    cache_dir.display()
                ),
            )
        })?;
    temporary
        .as_file_mut()
        .set_len(before.image_bytes)
        .map_err(|err| {
            backend_error(
                backend,
                format!(
                    "sizing sparse base image {} to {} bytes failed: {err}",
                    temporary.path().display(),
                    before.image_bytes
                ),
            )
        })?;

    let mut command = Command::new("mkfs.ext4");
    command
        .arg("-F")
        .arg("-q")
        .arg("-d")
        .arg(source)
        .arg("--")
        .arg(temporary.path());
    run_command(backend, command, "creating cached ext4 base image")?;

    let after = fingerprint_source(backend, source)?;
    if &after != before {
        return Err(backend_error(
            backend,
            format!(
                "rootfs {} changed while its base image was being built; temporary image discarded",
                source.display()
            ),
        ));
    }
    temporary.persist(base).map_err(|err| {
        backend_error(
            backend,
            format!(
                "publishing cache entry {} atomically failed: {}",
                base.display(),
                err.error
            ),
        )
    })?;
    Ok(())
}

fn clone_image(backend: &'static str, base: &Path, destination: &Path) -> Result<()> {
    let mut command = Command::new("cp");
    command
        .arg("--reflink=auto")
        .arg("--sparse=always")
        .arg("--")
        .arg(base)
        .arg(destination);
    run_command(backend, command, "cloning cached ext4 base image")
}

fn run_command(backend: &'static str, mut command: Command, action: &str) -> Result<()> {
    let description = format!("{command:?}");
    let output = command.output().map_err(|err| {
        backend_error(
            backend,
            format!("{action}: could not run {description}: {err}"),
        )
    })?;
    if output.status.success() {
        return Ok(());
    }
    Err(backend_error(
        backend,
        format!(
            "{action}: {description} exited with {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout).trim_end(),
            String::from_utf8_lossy(&output.stderr).trim_end()
        ),
    ))
}

fn validate_guest_files(
    backend: &'static str,
    source: &Path,
    files: &[GuestFile],
) -> Result<Vec<InjectionPlan>> {
    let mut planned_directories = BTreeSet::new();
    let mut plans = Vec::with_capacity(files.len());
    for file in files {
        let guest_path = normalize_guest_path(backend, &file.path, false)?;
        let components: Vec<_> = Path::new(&guest_path)
            .components()
            .filter_map(|component| match component {
                Component::Normal(component) => component.to_str(),
                _ => None,
            })
            .collect();
        let (final_component, parents) = components.split_last().ok_or_else(|| {
            backend_error(backend, format!("guest file path {:?} is empty", file.path))
        })?;
        let mut host_path = source.to_path_buf();
        let mut parent_path = String::new();
        let mut missing_parents = Vec::new();
        for parent in parents {
            host_path.push(parent);
            parent_path.push('/');
            parent_path.push_str(parent);
            match fs::symlink_metadata(&host_path) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(backend_error(
                        backend,
                        format!(
                            "cannot inject {}: source parent {} is a symlink or not a directory",
                            file.path,
                            host_path.display()
                        ),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if planned_directories.insert(parent_path.clone()) {
                        missing_parents.push(parent_path.clone());
                    }
                }
                Err(err) => {
                    return Err(backend_error(
                        backend,
                        format!(
                            "inspecting source parent {} failed: {err}",
                            host_path.display()
                        ),
                    ));
                }
            }
        }
        host_path.push(final_component);
        match fs::symlink_metadata(&host_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(backend_error(
                    backend,
                    format!(
                        "cannot inject {}: source destination {} is a symlink or not a regular file",
                        file.path,
                        host_path.display()
                    ),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(backend_error(
                    backend,
                    format!(
                        "inspecting source destination {} failed: {err}",
                        host_path.display()
                    ),
                ));
            }
        }
        plans.push(InjectionPlan {
            guest_path,
            missing_parents,
        });
    }
    Ok(plans)
}

fn normalize_guest_path(
    backend: &'static str,
    value: &str,
    allow_absolute: bool,
) -> Result<String> {
    if value.is_empty() {
        return Err(backend_error(
            backend,
            "guest file path is empty".to_string(),
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(backend_error(
            backend,
            "guest file path contains a NUL byte".to_string(),
        ));
    }
    if value
        .as_bytes()
        .iter()
        .any(|byte| matches!(byte, b'\n' | b'\r'))
    {
        return Err(backend_error(
            backend,
            format!("guest file path {value:?} contains a command-file line break"),
        ));
    }
    let path = Path::new(value);
    if path.is_absolute() && !allow_absolute {
        return Err(backend_error(
            backend,
            format!("guest file path {value:?} must be relative"),
        ));
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(component) => {
                let component = component.to_str().ok_or_else(|| {
                    backend_error(backend, format!("guest file path {value:?} is not UTF-8"))
                })?;
                components.push(component);
            }
            Component::CurDir => {}
            Component::RootDir if allow_absolute => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(backend_error(
                    backend,
                    format!("guest file path {value:?} contains an unsafe component"),
                ));
            }
        }
    }
    if components.is_empty() {
        return Err(backend_error(
            backend,
            format!("guest file path {value:?} does not name a file"),
        ));
    }
    Ok(format!("/{}", components.join("/")))
}

fn inject_guest_files(
    backend: &'static str,
    destination: &Path,
    files: &[GuestFile],
    plans: &[InjectionPlan],
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let temporary = Builder::new()
        .prefix(".catnap-debugfs-")
        .tempdir()
        .map_err(|err| {
            backend_error(
                backend,
                format!("creating temporary debugfs payload directory failed: {err}"),
            )
        })?;
    let mut commands = Vec::new();
    for (index, (file, plan)) in files.iter().zip(plans).enumerate() {
        let guest = plan.guest_path.as_bytes();
        append_debugfs_command(&mut commands, backend, "rm", &[guest])?;
        for parent in &plan.missing_parents {
            let parent = parent.as_bytes();
            append_debugfs_command(&mut commands, backend, "mkdir", &[parent])?;
            append_inode_fields(&mut commands, backend, parent, 0o040755)?;
        }

        let payload = temporary.path().join(format!("payload-{index}"));
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&payload)
            .map_err(|err| {
                backend_error(
                    backend,
                    format!(
                        "creating debugfs payload {} failed: {err}",
                        payload.display()
                    ),
                )
            })?;
        output.write_all(file.data).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "writing debugfs payload {} failed: {err}",
                    payload.display()
                ),
            )
        })?;
        drop(output);

        append_debugfs_command(
            &mut commands,
            backend,
            "write",
            &[payload.as_os_str().as_bytes(), guest],
        )?;
        // GuestFile's type bits are informational; debugfs write always creates
        // a regular file. Force that type while preserving all permission bits.
        append_inode_fields(
            &mut commands,
            backend,
            guest,
            0o100000 | (file.mode & 0o7777),
        )?;
    }
    let command_path = temporary.path().join("commands");
    fs::write(&command_path, &commands).map_err(|err| {
        backend_error(
            backend,
            format!(
                "writing debugfs command file {} failed: {err}",
                command_path.display()
            ),
        )
    })?;

    let output = Command::new("debugfs")
        .arg("-w")
        .arg("-f")
        .arg(&command_path)
        .arg("--")
        .arg(destination)
        .output()
        .map_err(|err| {
            backend_error(
                backend,
                format!("running one debugfs injection pass failed: {err}"),
            )
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let unexpected: Vec<_> = useful_stderr_lines(&stderr)
        .filter(|line| !is_version_chatter(line) && !is_expected_injection_line(line))
        .collect();
    if !output.status.success() || !unexpected.is_empty() {
        return Err(debugfs_failure(
            backend,
            "injecting guest files",
            &output,
            &unexpected,
        ));
    }
    Ok(())
}

fn append_inode_fields(
    commands: &mut Vec<u8>,
    backend: &'static str,
    guest_path: &[u8],
    mode: u32,
) -> Result<()> {
    let mode = format!("0{mode:o}");
    append_debugfs_command(
        commands,
        backend,
        "set_inode_field",
        &[guest_path, b"mode", mode.as_bytes()],
    )?;
    append_debugfs_command(
        commands,
        backend,
        "set_inode_field",
        &[guest_path, b"uid", b"0"],
    )?;
    append_debugfs_command(
        commands,
        backend,
        "set_inode_field",
        &[guest_path, b"gid", b"0"],
    )
}

fn append_debugfs_command(
    commands: &mut Vec<u8>,
    backend: &'static str,
    operation: &str,
    arguments: &[&[u8]],
) -> Result<()> {
    let mut line = operation.as_bytes().to_vec();
    for argument in arguments {
        line.push(b' ');
        line.extend_from_slice(&quote_debugfs_argument(backend, argument)?);
    }
    if line.len() > DEBUGFS_MAX_COMMAND_BYTES {
        return Err(backend_error(
            backend,
            format!(
                "debugfs command is {} bytes, exceeding the safe {}-byte limit",
                line.len(),
                DEBUGFS_MAX_COMMAND_BYTES
            ),
        ));
    }
    line.push(b'\n');
    commands.extend_from_slice(&line);
    Ok(())
}

/// debugfs uses the `ss` parser: double quotes quote whitespace and a doubled
/// double quote inside one produces a literal quote. Backslashes have no escape
/// meaning. Line breaks and NUL cannot be represented safely in its command file.
fn quote_debugfs_argument(backend: &'static str, argument: &[u8]) -> Result<Vec<u8>> {
    if argument
        .iter()
        .any(|byte| matches!(byte, 0 | b'\n' | b'\r'))
    {
        return Err(backend_error(
            backend,
            "a debugfs argument contains a NUL or line break".to_string(),
        ));
    }
    let mut quoted = Vec::with_capacity(argument.len() + 2);
    quoted.push(b'"');
    for byte in argument {
        if *byte == b'"' {
            quoted.push(b'"');
        }
        quoted.push(*byte);
    }
    quoted.push(b'"');
    Ok(quoted)
}

fn useful_stderr_lines(stderr: &str) -> impl Iterator<Item = &str> {
    stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
}

fn is_version_chatter(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("debugfs ") else {
        return false;
    };
    let Some((version, date)) = rest.split_once(' ') else {
        return false;
    };
    !version.is_empty()
        && version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && date.starts_with('(')
        && date.ends_with(')')
}

fn is_expected_injection_line(line: &str) -> bool {
    if matches!(
        line,
        "rm: File not found"
            | "rm: File not found by ext2_lookup"
            | "rm: File not found while trying to resolve filename"
            | "rm: File not found by ext2_lookup while trying to resolve filename"
    ) {
        return true;
    }
    let Some(message) = line
        .strip_prefix("mkdir:")
        .or_else(|| line.strip_prefix("ext2fs_mkdir:"))
        .map(str::trim)
    else {
        return false;
    };
    ["File exists", "Ext2 directory already exists"]
        .into_iter()
        .any(|expected| {
            message == expected
                || message.strip_prefix(expected).is_some_and(|suffix| {
                    suffix == " while creating directory"
                        || (suffix.starts_with(" while creating directory \"")
                            && suffix.ends_with('"'))
                })
        })
}

fn is_missing_file_line(line: &str, guest_path: &str) -> bool {
    let Some(message) = line
        .strip_prefix(guest_path)
        .and_then(|line| line.strip_prefix(": "))
        .or_else(|| line.strip_prefix("cat: "))
    else {
        return false;
    };
    matches!(
        message,
        "File not found"
            | "File not found by ext2_lookup"
            | "File not found while trying to resolve filename"
            | "File not found by ext2_lookup while trying to resolve filename"
    )
}

fn debugfs_failure(
    backend: &'static str,
    action: &str,
    output: &Output,
    unexpected: &[&str],
) -> Error {
    backend_error(
        backend,
        format!(
            "debugfs {action} failed with status {}; unexpected stderr: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            if unexpected.is_empty() {
                "none".to_string()
            } else {
                unexpected.join(" | ")
            },
            String::from_utf8_lossy(&output.stdout).trim_end(),
            String::from_utf8_lossy(&output.stderr).trim_end()
        ),
    )
}

#[derive(Debug)]
struct CacheEntry {
    path: PathBuf,
    logical_bytes: u64,
    modified: (i64, i64),
}

fn prune_cache(backend: &'static str, cache_dir: &Path, max_bytes: u64) -> Result<()> {
    let entries = fs::read_dir(cache_dir).map_err(|err| {
        backend_error(
            backend,
            format!(
                "reading image cache directory {} failed: {err}",
                cache_dir.display()
            ),
        )
    })?;
    let mut cached = Vec::new();
    let mut total = 0_u64;
    for entry in entries {
        let entry = entry.map_err(|err| {
            backend_error(
                backend,
                format!(
                    "reading an image cache entry in {} failed: {err}",
                    cache_dir.display()
                ),
            )
        })?;
        if entry.path().extension() != Some(OsStr::new("ext4")) {
            continue;
        }
        // Never follow or remove symlinks, and do not recurse into directories.
        let metadata = fs::symlink_metadata(entry.path()).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "inspecting cache entry {} failed: {err}",
                    entry.path().display()
                ),
            )
        })?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            continue;
        }
        total = total.checked_add(metadata.len()).ok_or_else(|| {
            backend_error(
                backend,
                "logical image cache size overflowed u64".to_string(),
            )
        })?;
        cached.push(CacheEntry {
            path: entry.path(),
            logical_bytes: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
        });
    }
    cached.sort_by(|left, right| {
        left.modified
            .cmp(&right.modified)
            .then_with(|| left.path.cmp(&right.path))
    });
    for entry in cached {
        if total <= max_bytes {
            break;
        }
        fs::remove_file(&entry.path).map_err(|err| {
            backend_error(
                backend,
                format!(
                    "pruning old cache entry {} failed: {err}",
                    entry.path.display()
                ),
            )
        })?;
        total = total.checked_sub(entry.logical_bytes).ok_or_else(|| {
            backend_error(
                backend,
                "logical image cache accounting underflowed".to_string(),
            )
        })?;
    }
    Ok(())
}

fn refresh_cache_mtime(backend: &'static str, path: &Path) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| backend_error(backend, "cache entry path contains a NUL byte".to_string()))?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    ];
    // SAFETY: `path` is NUL-terminated and alive, and `times` points to two
    // initialized timespec values for the duration of this call.
    if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) } == -1 {
        return Err(backend_error(
            backend,
            format!(
                "refreshing cache-entry mtime failed: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKEND: &str = "test-image-cache";

    fn guest_file(path: &str, data: &'static [u8], mode: u32) -> GuestFile {
        GuestFile {
            path: path.to_string(),
            data,
            mode,
        }
    }

    fn set_mtime(path: &Path, seconds: i64, nanoseconds: i64) {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: seconds as _,
                tv_nsec: nanoseconds as _,
            },
        ];
        // SAFETY: the pointers refer to live C string and timespec arrays.
        assert_ne!(
            unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) },
            -1,
            "utimensat failed: {}",
            io::Error::last_os_error()
        );
    }

    #[test]
    fn fingerprint_is_deterministic_and_includes_directories() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/file"), b"contents").unwrap();
        std::os::unix::fs::symlink("nested/file", source.join("link")).unwrap();

        let first = fingerprint_source(BACKEND, &source).unwrap();
        let second = fingerprint_source(BACKEND, &source).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.hash.len(), 64);
        assert_eq!(first.used_bytes, 8);
        assert_eq!(first.file_count, 4);
        assert_eq!(first.image_bytes, 64 * MIB);

        let mut permissions = fs::metadata(source.join("nested")).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(source.join("nested"), permissions).unwrap();
        assert_ne!(
            fingerprint_source(BACKEND, &source).unwrap().hash,
            first.hash,
            "directory metadata was not included"
        );
    }

    #[test]
    fn fingerprint_tracks_size_mode_mtime_and_symlink_target() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        fs::create_dir(&source).unwrap();
        let file = source.join("file");
        fs::write(&file, b"a").unwrap();
        let initial = fingerprint_source(BACKEND, &source).unwrap();

        fs::write(&file, b"longer").unwrap();
        let larger = fingerprint_source(BACKEND, &source).unwrap();
        assert_ne!(larger.hash, initial.hash);

        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&file, permissions).unwrap();
        let mode_changed = fingerprint_source(BACKEND, &source).unwrap();
        assert_ne!(mode_changed.hash, larger.hash);

        set_mtime(&file, 123_456, 789);
        let mtime_changed = fingerprint_source(BACKEND, &source).unwrap();
        assert_ne!(mtime_changed.hash, mode_changed.hash);
        assert_eq!(fs::symlink_metadata(&file).unwrap().mtime_nsec(), 789);

        let link = source.join("link");
        std::os::unix::fs::symlink("first-target", &link).unwrap();
        let first_target = fingerprint_source(BACKEND, &source).unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("second-target", &link).unwrap();
        let second_target = fingerprint_source(BACKEND, &source).unwrap();
        assert_ne!(second_target.hash, first_target.hash);

        let outside = temporary.path().join("outside");
        fs::write(&outside, b"outside").unwrap();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let before_outside_change = fingerprint_source(BACKEND, &source).unwrap();
        fs::write(&outside, b"changed outside contents").unwrap();
        set_mtime(&outside, 999_999, 111);
        assert_eq!(
            fingerprint_source(BACKEND, &source).unwrap(),
            before_outside_change,
            "fingerprint followed a symlink out of the source tree"
        );
    }

    #[test]
    fn cache_cap_parsing_is_checked() {
        assert_eq!(cache_max_bytes(BACKEND, None).unwrap(), 1024 * MIB);
        assert_eq!(
            cache_max_bytes(BACKEND, Some(OsString::from("0"))).unwrap(),
            0
        );
        assert_eq!(
            cache_max_bytes(BACKEND, Some(OsString::from("18446744073709551615"))).unwrap(),
            u64::MAX
        );
        for invalid in ["", "-1", "1 GiB", "18446744073709551616"] {
            assert!(
                cache_max_bytes(BACKEND, Some(OsString::from(invalid))).is_err(),
                "accepted invalid cap {invalid:?}"
            );
        }
    }

    #[test]
    fn pruning_removes_oldest_only_ext4_regular_files() {
        let temporary = tempfile::tempdir().unwrap();
        let old = temporary.path().join("old.ext4");
        let new = temporary.path().join("new.ext4");
        let notes = temporary.path().join("notes.txt");
        let temporary_image = temporary.path().join("build.tmp");
        fs::write(&old, vec![1_u8; 10]).unwrap();
        fs::write(&new, vec![2_u8; 20]).unwrap();
        fs::write(&notes, vec![3_u8; 100]).unwrap();
        fs::write(&temporary_image, vec![4_u8; 50]).unwrap();
        set_mtime(&old, 100, 0);
        set_mtime(&new, 200, 0);

        prune_cache(BACKEND, temporary.path(), 25).unwrap();
        assert!(!old.exists());
        assert_eq!(fs::metadata(&new).unwrap().len(), 20);
        assert_eq!(fs::metadata(&notes).unwrap().len(), 100);
        assert_eq!(fs::metadata(&temporary_image).unwrap().len(), 50);

        let link = temporary.path().join("link.ext4");
        std::os::unix::fs::symlink(&notes, &link).unwrap();
        let directory = temporary.path().join("directory.ext4");
        fs::create_dir(&directory).unwrap();
        prune_cache(BACKEND, temporary.path(), 0).unwrap();
        assert!(!new.exists());
        assert!(notes.exists());
        assert!(temporary_image.exists());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(directory.is_dir());
    }

    #[test]
    fn guest_paths_and_debugfs_arguments_cannot_inject_commands() {
        for unsafe_path in [
            "",
            ".",
            "./",
            "/absolute",
            "../escape",
            "a/../../escape",
            "bad\0path",
            "bad\n!touch /tmp/pwned",
            "bad\rmkdir /pwned",
        ] {
            assert!(
                normalize_guest_path(BACKEND, unsafe_path, false).is_err(),
                "accepted unsafe path {unsafe_path:?}"
            );
        }
        assert_eq!(
            normalize_guest_path(BACKEND, "a/./b//c", false).unwrap(),
            "/a/b/c"
        );
        assert_eq!(
            normalize_guest_path(READ_BACKEND, "/a/b", true).unwrap(),
            "/a/b"
        );

        let quoted = quote_debugfs_argument(BACKEND, b"/a \"quoted\" ;!#$\\path").unwrap();
        assert_eq!(quoted, b"\"/a \"\"quoted\"\" ;!#$\\path\"");
        assert!(quote_debugfs_argument(BACKEND, b"bad\nquit").is_err());
        assert!(quote_debugfs_argument(BACKEND, b"bad\0arg").is_err());

        let oversized = vec![b'x'; DEBUGFS_MAX_COMMAND_BYTES + 1];
        let mut commands = Vec::new();
        assert!(append_debugfs_command(&mut commands, BACKEND, "rm", &[&oversized]).is_err());
        assert!(commands.is_empty(), "partial unsafe command was retained");
    }

    #[test]
    fn source_injection_validation_rejects_symlinks_and_bad_types() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        let outside = temporary.path().join("outside");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, source.join("linked-parent")).unwrap();
        fs::write(source.join("plain-parent"), b"not a directory").unwrap();
        std::os::unix::fs::symlink(outside.join("target"), source.join("linked-destination"))
            .unwrap();
        fs::create_dir(source.join("directory-destination")).unwrap();

        for path in [
            "linked-parent/file",
            "plain-parent/file",
            "linked-destination",
            "directory-destination",
        ] {
            let files = [guest_file(path, b"payload", 0o100644)];
            assert!(
                validate_guest_files(BACKEND, &source, &files).is_err(),
                "accepted unsafe source destination {path:?}"
            );
        }
        assert!(!outside.join("file").exists());

        let files = [
            guest_file("new/first", b"one", 0o100644),
            guest_file("new/second", b"two", 0o100644),
        ];
        let plans = validate_guest_files(BACKEND, &source, &files).unwrap();
        assert_eq!(plans[0].missing_parents, ["/new"]);
        assert!(plans[1].missing_parents.is_empty());
    }

    #[test]
    fn debugfs_stderr_filter_is_limited_to_expected_failures() {
        for expected in [
            "rm: File not found by ext2_lookup while trying to resolve filename",
            "rm: File not found while trying to resolve filename",
            "mkdir: File exists while creating directory",
            "ext2fs_mkdir: Ext2 directory already exists while creating directory \"x\"",
            "mkdir: Ext2 directory already exists",
        ] {
            assert!(is_expected_injection_line(expected), "rejected {expected}");
        }
        for unexpected in [
            "rm: Permission denied while trying to resolve filename",
            "mkdir: No space left on device",
            "write: File not found by ext2_lookup",
            "set_inode_field: Bad value - mode",
            "rm: File not found; write: Permission denied",
            "mkdir: File exists while creating directory; write: disk full",
            "debugfs: Filesystem not open",
        ] {
            assert!(!is_expected_injection_line(unexpected));
        }
        assert!(is_version_chatter("debugfs 1.46.5 (30-Dec-2021)"));
        assert!(!is_version_chatter("debugfs: 1.46.5 (30-Dec-2021)"));
        assert!(is_missing_file_line(
            "/missing: File not found by ext2_lookup",
            "/missing"
        ));
        assert!(!is_missing_file_line(
            "/other: File not found by ext2_lookup",
            "/missing"
        ));
    }

    #[cfg(target_os = "linux")]
    fn require_e2fsprogs() {
        for (tool, version_arg) in [
            ("mkfs.ext4", "-V"),
            ("debugfs", "-V"),
            ("e2fsck", "-V"),
            ("cp", "--version"),
        ] {
            let output = Command::new(tool)
                .arg(version_arg)
                .output()
                .unwrap_or_else(|err| {
                    panic!("required Linux image-cache tool {tool:?} is unavailable: {err}")
                });
            assert!(
                output.status.success(),
                "required tool {tool:?} failed its version check: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn cache_entries(cache: &Path) -> Vec<PathBuf> {
        let mut entries: Vec<_> = fs::read_dir(cache)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension() == Some(OsStr::new("ext4")))
            .collect();
        entries.sort();
        entries
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_cached_build_hit_injection_readback_and_prune() {
        require_e2fsprogs();
        let temporary = tempfile::tempdir().unwrap();
        let cache = temporary.path().join("cache");
        let source = temporary.path().join("source");
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::write(source.join("etc/base"), b"base contents\n").unwrap();
        fs::write(source.join("catnap-agent"), b"old agent").unwrap();
        let files = [
            guest_file("catnap-agent", b"new agent\n", 0o100755),
            guest_file(
                "run/catnap \"quoted\"/spec.json",
                b"  {\"from\":\"cache\"}\n",
                0o100640,
            ),
        ];
        let first = temporary.path().join("first.ext4");
        assert_eq!(
            write_cached_image_at(BACKEND, &source, &first, &files, &cache, 64 * MIB,).unwrap(),
            CacheStatus::Built
        );
        assert_eq!(cache_entries(&cache).len(), 1);
        let base = cache_entries(&cache)[0].clone();
        assert_eq!(
            read_image_text(&first, "etc/base").unwrap(),
            Some("base contents".to_string())
        );
        assert_eq!(
            read_image_text(&first, "catnap-agent").unwrap(),
            Some("new agent".to_string())
        );
        assert_eq!(
            read_image_text(&first, "/run/catnap \"quoted\"/spec.json").unwrap(),
            Some("{\"from\":\"cache\"}".to_string())
        );
        assert_eq!(read_image_text(&first, "missing").unwrap(), None);
        assert_eq!(
            read_image_text(&base, "run/catnap \"quoted\"/spec.json").unwrap(),
            None,
            "guest injection contaminated the cached base"
        );

        let guest = normalize_guest_path(BACKEND, &files[1].path, false).unwrap();
        let quoted = quote_debugfs_argument(BACKEND, guest.as_bytes()).unwrap();
        let request = [b"stat ".as_slice(), quoted.as_slice()].concat();
        let request = OsStr::from_bytes(&request);
        let stat = Command::new("debugfs")
            .arg("-R")
            .arg(request)
            .arg("--")
            .arg(&first)
            .output()
            .unwrap();
        assert!(stat.status.success());
        let stat = String::from_utf8(stat.stdout).unwrap();
        assert!(
            stat.lines()
                .any(|line| line.contains("Mode:") && line.contains("0640"))
        );
        assert!(
            stat.lines().any(|line| line.contains("User:")
                && line.contains("Group:")
                && line.contains(" 0"))
        );

        // A hit must clone the untouched base and refresh its LRU timestamp.
        set_mtime(&base, 100, 0);
        let second = temporary.path().join("second.ext4");
        assert_eq!(
            write_cached_image_at(BACKEND, &source, &second, &files, &cache, 64 * MIB,).unwrap(),
            CacheStatus::Hit
        );
        assert_ne!(fs::metadata(&base).unwrap().mtime(), 100);
        assert_eq!(
            read_image_text(&second, "run/catnap \"quoted\"/spec.json").unwrap(),
            Some("{\"from\":\"cache\"}".to_string())
        );

        let check = Command::new("e2fsck")
            .arg("-fn")
            .arg(&second)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "e2fsck failed:\n{}\n{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );

        // A second fingerprint at the one-image cap must evict the old base,
        // while leaving non-cache user files alone.
        let notes = cache.join("do-not-delete.txt");
        fs::write(&notes, b"user data").unwrap();
        set_mtime(&base, 100, 0);
        fs::write(source.join("etc/base"), b"changed base contents\n").unwrap();
        let third = temporary.path().join("third.ext4");
        assert_eq!(
            write_cached_image_at(BACKEND, &source, &third, &files, &cache, 64 * MIB,).unwrap(),
            CacheStatus::Built
        );
        assert!(!base.exists(), "oldest base was not pruned");
        assert_eq!(cache_entries(&cache).len(), 1);
        assert_eq!(fs::read(&notes).unwrap(), b"user data");
        assert_eq!(
            read_image_text(&third, "etc/base").unwrap(),
            Some("changed base contents".to_string())
        );
    }
}
