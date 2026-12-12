//! Offline import of a legacy certificate from an existing FileStorage directory.
//! Stop every writer before running this example. Keep a backup of the store.

use certon::FileStorage;
use certon::storage::migrate_certificate_snapshot;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [directory, issuer, names] = args.as_slice() else {
        return Err("expected an existing storage directory, issuer key and names key".into());
    };
    let directory = std::fs::canonicalize(directory)?;
    if !directory.is_dir() {
        return Err("expected a storage directory".into());
    }
    if migrate_certificate_snapshot(&FileStorage::new(directory), issuer, names).await? {
        println!("Published a certificate snapshot. Original files retained.");
    } else {
        println!("A snapshot already exists. No data written.");
    }
    Ok(())
}
