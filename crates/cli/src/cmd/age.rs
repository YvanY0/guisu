//! Age encryption identity management.
//!
//! Commands for generating and showing post-quantum age identities.

use anyhow::{Context, Result};
use guisu_crypto::{
    Identity, IdentityFile, Recipient, decrypt_inline, encrypt_file_content, encrypt_inline,
    load_identities,
};
use owo_colors::OwoColorize;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use guisu_config::Config;

/// Generate a new post-quantum age identity.
///
/// Without an explicit output path, uses the configured identity path or the
/// default location. An existing key is never overwritten.
///
/// # Errors
///
/// Returns an error if the target already contains a key, the parent directory
/// cannot be created, or the identity file cannot be saved.
pub fn generate(output: Option<PathBuf>, config: &Config) -> Result<()> {
    let output_path = if let Some(path) = output {
        path
    } else {
        config.age_identity_paths().into_iter().next().ok_or_else(|| {
            anyhow::anyhow!(
                "Could not determine config directory. Please specify output path with --output."
            )
        })?
    };

    let identity = Identity::generate();
    let public_key = identity.to_public();

    if output_path.symlink_metadata().is_ok() {
        return Err(anyhow::anyhow!(
            "Identity file already exists: {}\n\
             Refusing to overwrite an existing key. Remove it first, or pass --output <path>.",
            output_path.display()
        ));
    }

    let parent = output_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "Identity file has no parent directory: {}",
            output_path.display()
        )
    })?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create directory: {}", parent.display()))?;
    let temp = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "Failed to create identity file beside {}",
            output_path.display()
        )
    })?;
    IdentityFile::save(temp.path(), &[identity]).context("Failed to save identity file")?;
    temp.persist_noclobber(&output_path)
        .map_err(|error| error.error)
        .with_context(|| {
            format!(
                "Identity file already exists or cannot be created: {}",
                output_path.display()
            )
        })?;

    println!("Generated new post-quantum age identity");
    println!("Private key saved to: {}", output_path.display());
    println!("\nPublic key: {public_key}");
    println!("Fingerprint: {}", public_key.fingerprint());
    println!("\nKeep your private key secure!");
    println!("Share your public key with others to allow them to encrypt files for you.");
    Ok(())
}

/// Show configured age public key fingerprints.
///
/// Pass `full` to print the complete keys instead.
///
/// # Errors
///
/// Returns an error if configured identities cannot be loaded.
pub fn show(config: &Config, full: bool) -> Result<()> {
    let identities = config.age_identities()?;
    println!("Age public keys:");
    for (index, identity) in identities.iter().enumerate() {
        let recipient = identity.to_public();
        if full {
            println!("  {}: {}", index + 1, recipient);
        } else {
            println!("  {}: {}", index + 1, recipient.fingerprint());
        }
    }
    Ok(())
}

/// Resolve recipients for `guisu age encrypt`.
///
/// Explicit `--recipients` win. Otherwise configured `[age] recipient(s)` are
/// preferred, falling back to public keys derived from all configured
/// identities only when no recipients are configured.
fn resolve_encrypt_recipients(
    recipient_strs: &[String],
    config: &Config,
) -> Result<Vec<Recipient>> {
    if !recipient_strs.is_empty() {
        return recipient_strs
            .iter()
            .map(|value| value.parse::<Recipient>())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("Failed to parse post-quantum recipient");
    }

    let identities = config.age_identities()?;
    Ok(config.age_encryption_recipients(&identities)?)
}

/// Encrypt and print an inline value.
///
/// # Errors
///
/// Returns an error if recipients cannot be parsed or encryption fails.
pub fn encrypt(
    value: Option<String>,
    interactive: bool,
    recipient_strs: &[String],
    config: &Config,
) -> Result<()> {
    let recipients = resolve_encrypt_recipients(recipient_strs, config)?;

    let plaintext = match value {
        Some(value) if !interactive => value,
        _ => {
            print!("Enter value to encrypt: ");
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            input.trim().to_owned()
        }
    };

    if plaintext.is_empty() {
        anyhow::bail!("No value provided to encrypt");
    }

    let encrypted = encrypt_inline(&plaintext, &recipients).context("Failed to encrypt value")?;
    println!("{encrypted}");

    if interactive {
        println!("\nCopy the above encrypted value into your configuration file.");
        println!("Use {{ encrypted_value | decrypt }} in templates to decrypt it.");
    }
    Ok(())
}

/// Decrypt an inline encrypted value using configured post-quantum identities.
///
/// # Errors
///
/// Returns an error if identities cannot be loaded or decryption fails.
pub fn decrypt(value: &str, config: &Config) -> Result<()> {
    let identities = config.age_identities()?;
    let plaintext = decrypt_inline(value, &identities).context("Failed to decrypt value")?;
    println!("{plaintext}");
    Ok(())
}

/// Load the configured identities and the new identities' recipients for migration.
fn load_migration_identities(
    config: &Config,
    new_identity_paths: &[PathBuf],
) -> Result<(Vec<Identity>, Vec<Recipient>)> {
    let old_identities = config.age_identities()?;
    let mut new_recipients = Vec::new();

    for path in new_identity_paths {
        let identities = load_identities(path)
            .with_context(|| format!("Failed to load new identity: {}", path.display()))?;
        new_recipients.extend(identities.iter().map(Identity::to_public));
    }

    Ok((old_identities, new_recipients))
}

/// Scan the source tree for encrypted files and inline encrypted values.
fn scan_encrypted_files(source_dir: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    println!("{}", "Scanning for encrypted files...".dimmed());
    let mut encrypted_files = Vec::new();
    let mut inline_files = Vec::new();

    for entry in WalkDir::new(source_dir) {
        let entry = entry.with_context(|| format!("Failed to scan {}", source_dir.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path().to_path_buf();
        if path.extension().is_some_and(|extension| extension == "age") {
            encrypted_files.push(path);
        } else if std::fs::read_to_string(&path)
            .is_ok_and(|content| guisu_crypto::has_inline_encrypted_values(&content))
        {
            inline_files.push(path);
        }
    }

    Ok((encrypted_files, inline_files))
}

/// Display the files that will be migrated.
fn display_migration_file_list(
    encrypted_files: &[PathBuf],
    inline_files: &[PathBuf],
    source_dir: &Path,
) {
    println!("\n{}", "Files to be migrated:".bold());
    if !encrypted_files.is_empty() {
        println!("\nEncrypted files (.age):");
        for file in encrypted_files {
            println!(
                "  • {}",
                file.strip_prefix(source_dir).unwrap_or(file).display()
            );
        }
    }
    if !inline_files.is_empty() {
        println!("\nFiles with inline encryption:");
        for file in inline_files {
            println!(
                "  • {}",
                file.strip_prefix(source_dir).unwrap_or(file).display()
            );
        }
    }
}

/// Re-encrypt matching files and return migrated and failed file counts.
fn perform_file_migrations(
    encrypted_files: &[PathBuf],
    inline_files: &[PathBuf],
    source_dir: &Path,
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> (usize, usize) {
    println!("\n{}", "Migrating files...".bold());
    let mut migrated_count = 0;
    let mut error_count = 0;

    for file in encrypted_files {
        match migrate_encrypted_file(file, old_identities, new_recipients) {
            Ok(()) => {
                println!(
                    "  {} {}",
                    "✓".green(),
                    file.strip_prefix(source_dir).unwrap_or(file).display()
                );
                migrated_count += 1;
            }
            Err(error) => {
                println!(
                    "  {} {}",
                    "✗".red(),
                    file.strip_prefix(source_dir).unwrap_or(file).display()
                );
                eprintln!("    Error: {error}");
                error_count += 1;
            }
        }
    }
    for file in inline_files {
        match migrate_inline_file(file, old_identities, new_recipients) {
            Ok(()) => {
                println!(
                    "  {} {}",
                    "✓".green(),
                    file.strip_prefix(source_dir).unwrap_or(file).display()
                );
                migrated_count += 1;
            }
            Err(error) => {
                println!(
                    "  {} {}",
                    "✗".red(),
                    file.strip_prefix(source_dir).unwrap_or(file).display()
                );
                eprintln!("    Error: {error}");
                error_count += 1;
            }
        }
    }

    (migrated_count, error_count)
}

/// Re-encrypt all source-tree secrets for the given post-quantum identities.
///
/// # Errors
///
/// Returns an error if identities cannot be loaded or prompting fails.
pub fn migrate(
    source_dir: &Path,
    config: &Config,
    new_identity_paths: &[PathBuf],
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    println!("{}", "Age Key Migration".bold());
    let (old_identities, new_recipients) = load_migration_identities(config, new_identity_paths)?;
    let (encrypted_files, inline_files) = scan_encrypted_files(source_dir)?;
    let total_files = encrypted_files.len() + inline_files.len();

    if total_files == 0 {
        println!(
            "{}",
            "No encrypted files found in source directory.".yellow()
        );
        return Ok(());
    }

    println!("\n{}", "Migration Summary:".bold());
    println!("  Encrypted files (.age):  {}", encrypted_files.len());
    println!("  Files with inline data:  {}", inline_files.len());
    println!("  Total files to migrate:  {total_files}");

    if dry_run || !yes {
        display_migration_file_list(&encrypted_files, &inline_files, source_dir);
    }
    if dry_run {
        println!("\n{}", "Dry run - no files were modified.".yellow());
        return Ok(());
    }

    if !yes {
        print!("\n{} (yes/no): ", "Proceed with migration?".bold());
        io::stdout().flush()?;
        let mut response = String::new();
        io::stdin().read_line(&mut response)?;
        if !matches!(response.trim().to_lowercase().as_str(), "yes" | "y") {
            println!("{}", "Migration cancelled.".yellow());
            return Ok(());
        }
    }

    let (migrated_count, error_count) = perform_file_migrations(
        &encrypted_files,
        &inline_files,
        source_dir,
        &old_identities,
        &new_recipients,
    );

    if error_count == 0 {
        println!(
            "\n{} Successfully migrated {} files.",
            "✓".green().bold(),
            migrated_count
        );
        Ok(())
    } else {
        println!(
            "\n{} Migrated {} files with {} errors.",
            "!".yellow().bold(),
            migrated_count,
            error_count
        );
        anyhow::bail!(
            "Migration incomplete: {error_count} file(s) failed after {migrated_count} succeeded"
        );
    }
}

fn atomic_replace(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("File has no parent directory: {}", path.display()))?;
    let permissions = std::fs::metadata(path)
        .with_context(|| format!("Failed to inspect file permissions: {}", path.display()))?
        .permissions();
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to create temporary file beside {}", path.display()))?;
    temp.as_file()
        .set_permissions(permissions)
        .with_context(|| format!("Failed to preserve file permissions: {}", path.display()))?;
    temp.write_all(contents)
        .with_context(|| format!("Failed to write temporary file for {}", path.display()))?;
    temp.as_file()
        .sync_all()
        .with_context(|| format!("Failed to sync temporary file for {}", path.display()))?;
    temp.persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("Failed to replace {}", path.display()))?;
    Ok(())
}

fn migrate_encrypted_file(
    file_path: &Path,
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> Result<()> {
    let encrypted_content = std::fs::read(file_path)?;
    let decrypted = guisu_crypto::decrypt(&encrypted_content, old_identities)
        .context("Failed to decrypt with configured identities")?;
    let re_encrypted = guisu_crypto::encrypt(&decrypted, new_recipients)
        .context("Failed to encrypt with new recipients")?;
    atomic_replace(file_path, &re_encrypted)?;
    Ok(())
}

fn migrate_inline_file(
    file_path: &Path,
    old_identities: &[Identity],
    new_recipients: &[Recipient],
) -> Result<()> {
    let content = std::fs::read_to_string(file_path)
        .with_context(|| format!("Failed to read file: {}", file_path.display()))?;
    let re_encrypted = encrypt_file_content(&content, old_identities, new_recipients)
        .context("Failed to re-encrypt inline values")?;
    if re_encrypted == content {
        anyhow::bail!("No inline values were re-encrypted");
    }
    atomic_replace(file_path, re_encrypted.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    #![expect(
        clippy::indexing_slicing,
        reason = "tests use known fixture indexes; production code is checked"
    )]
    use super::*;
    use guisu_crypto::encrypt_inline;
    use tempfile::TempDir;

    #[test]
    fn generated_identity_uses_pq_format() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("identity.txt");
        generate(Some(path.clone()), &Config::default()).unwrap();
        let contents = std::fs::read_to_string(path).unwrap();
        assert!(contents.contains("AGE-SECRET-KEY-PQ-"));
        assert!(contents.contains("age1pq"));
    }

    #[test]
    fn configured_relative_identity_path_is_resolved_for_generation() {
        let temp = TempDir::new().unwrap();
        let mut config =
            Config::from_toml_str("[age]\nidentities = ['keys/identity.txt']", temp.path())
                .unwrap();
        config.age.identity = None;
        assert_eq!(
            config.age_identity_paths().first().cloned(),
            Some(temp.path().join("keys/identity.txt"))
        );
    }

    #[test]
    fn existing_empty_identity_is_not_overwritten() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("identity.txt");
        std::fs::write(&path, "").unwrap();
        assert!(generate(Some(path.clone()), &Config::default()).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "");
    }

    #[cfg(unix)]
    #[test]
    fn identity_generation_rejects_symlink_output() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("identity.txt");
        std::fs::write(&target, "").unwrap();
        symlink(&target, &link).unwrap();

        assert!(generate(Some(link), &Config::default()).is_err());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "");
    }

    #[test]
    fn existing_identity_is_not_overwritten() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("identity.txt");
        std::fs::write(&path, "existing content").unwrap();
        assert!(generate(Some(path.clone()), &Config::default()).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "existing content");
    }

    #[test]
    fn atomic_replace_keeps_original_when_replacement_fails() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data");
        std::fs::write(&path, b"original").unwrap();

        assert!(atomic_replace(&path.join("missing"), b"replacement").is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"original");
    }

    #[test]
    fn migrate_encrypted_file_reencrypts_pq_to_new_pq_identity() {
        let temp = TempDir::new().unwrap();
        let old_identity = Identity::generate();
        let new_identity = Identity::generate();
        let encrypted = guisu_crypto::encrypt(b"secret", &[old_identity.to_public()]).unwrap();
        let path = temp.path().join("secret.age");
        std::fs::write(&path, encrypted).unwrap();

        migrate_encrypted_file(&path, &[old_identity], &[new_identity.to_public()]).unwrap();
        let migrated = std::fs::read(path).unwrap();
        assert_eq!(
            guisu_crypto::decrypt(&migrated, &[new_identity]).unwrap(),
            b"secret"
        );
    }

    #[test]
    fn migrate_inline_file_rejects_values_for_unknown_identity_without_changing_file() {
        let temp = TempDir::new().unwrap();
        let foreign_identity = Identity::generate();
        let configured_identity = Identity::generate();
        let new_identity = Identity::generate();
        let encrypted = encrypt_inline("secret", &[foreign_identity.to_public()]).unwrap();
        let content = format!("token = {encrypted}\n");
        let path = temp.path().join("config.txt");
        std::fs::write(&path, &content).unwrap();

        assert!(
            migrate_inline_file(&path, &[configured_identity], &[new_identity.to_public()])
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), content);
    }

    #[test]
    fn migrate_inline_file_preserves_plaintext_content() {
        let temp = TempDir::new().unwrap();
        let old_identity = Identity::generate();
        let new_identity = Identity::generate();
        let encrypted = encrypt_inline("secret", &[old_identity.to_public()]).unwrap();
        let content = format!("token = {encrypted}\nplain = unchanged");
        let path = temp.path().join("config.txt");
        std::fs::write(&path, content).unwrap();

        migrate_inline_file(&path, &[old_identity], &[new_identity.to_public()]).unwrap();
        let migrated = std::fs::read_to_string(path).unwrap();
        let decrypted = guisu_crypto::decrypt_file_content(&migrated, &[new_identity]).unwrap();
        assert!(decrypted.contains("secret"));
        assert!(decrypted.contains("plain = unchanged"));
    }

    fn config_with_identity(temp: &TempDir) -> (Config, Identity) {
        let identity = Identity::generate();
        let path = temp.path().join("key.txt");
        IdentityFile::save(&path, std::slice::from_ref(&identity)).unwrap();
        let mut config = Config::default();
        config.age.identity = Some(path);
        (config, identity)
    }

    #[test]
    fn encrypt_recipients_prefer_configured_recipients_over_identities() {
        let temp = TempDir::new().unwrap();
        let (mut config, identity) = config_with_identity(&temp);
        let configured_identity = Identity::generate();
        let configured_recipient = configured_identity.to_public();
        config.age.recipient = Some(configured_recipient.to_string());

        let recipients = resolve_encrypt_recipients(&[], &config).unwrap();

        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].to_string(), configured_recipient.to_string());
        assert_ne!(recipients[0].to_string(), identity.to_public().to_string());
    }

    #[test]
    fn encrypt_recipients_fall_back_to_all_identities() {
        let temp = TempDir::new().unwrap();
        let (config, identity) = config_with_identity(&temp);

        let recipients = resolve_encrypt_recipients(&[], &config).unwrap();

        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].to_string(), identity.to_public().to_string());
    }

    #[test]
    fn encrypt_recipients_use_explicit_recipients_first() {
        let temp = TempDir::new().unwrap();
        let (mut config, identity) = config_with_identity(&temp);
        let configured_identity = Identity::generate();
        config.age.recipient = Some(configured_identity.to_public().to_string());
        let explicit_identity = Identity::generate();
        let explicit_recipient = explicit_identity.to_public();

        let recipients =
            resolve_encrypt_recipients(&[explicit_recipient.to_string()], &config).unwrap();

        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].to_string(), explicit_recipient.to_string());
        assert_ne!(recipients[0].to_string(), identity.to_public().to_string());
        assert_ne!(
            recipients[0].to_string(),
            configured_identity.to_public().to_string()
        );
    }

    #[test]
    fn encrypt_recipients_report_missing_configuration() {
        let temp = TempDir::new().unwrap();
        let mut config = Config::default();
        config.age.identity = Some(temp.path().join("does-not-exist.txt"));

        assert!(resolve_encrypt_recipients(&[], &config).is_err());
    }

    #[test]
    fn scan_encrypted_files_uses_true_inline_detection() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("source");
        std::fs::create_dir_all(&source).unwrap();
        let identity = Identity::generate();
        let encrypted = encrypt_inline("secret", &[identity.to_public()]).unwrap();
        let inline_file = source.join("config.txt");
        let plain_file = source.join("plain.txt");
        let age_file = source.join("secret.age");
        std::fs::write(
            &inline_file,
            format!("image:foo\npassword = {encrypted}\nmessage: secret\n"),
        )
        .unwrap();
        std::fs::write(&plain_file, "image:foo\nmessage: secret\nage:short\n").unwrap();
        std::fs::write(&age_file, "encrypted").unwrap();

        let (mut encrypted_files, mut inline_files) = scan_encrypted_files(&source).unwrap();
        encrypted_files.sort();
        inline_files.sort();

        assert_eq!(encrypted_files, vec![age_file]);
        assert_eq!(inline_files, vec![inline_file]);
    }
}
