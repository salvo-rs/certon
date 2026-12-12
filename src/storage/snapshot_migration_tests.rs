use crate::FileStorage;
use crate::storage::{self, CertificateResource, Storage};

const NAME: &str = "snapshot.example";

async fn fixture() -> (tempfile::TempDir, FileStorage, CertificateResource) {
    let dir = tempfile::tempdir().unwrap();
    let storage = FileStorage::new(dir.path());
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let resource = CertificateResource {
        sans: vec![NAME.to_owned()],
        certificate_pem: cert.cert.pem().into_bytes(),
        private_key_pem: cert.signing_key.serialize_pem().into_bytes(),
        issuer_key: "ca".into(),
        issuer_data: None,
    };
    storage
        .store(
            &storage::site_cert_key("ca", NAME),
            &resource.certificate_pem,
        )
        .await
        .unwrap();
    storage
        .store(
            &storage::site_private_key("ca", NAME),
            &resource.private_key_pem,
        )
        .await
        .unwrap();
    storage
        .store(
            &storage::site_meta_key("ca", NAME),
            &serde_json::to_vec(&resource).unwrap(),
        )
        .await
        .unwrap();
    (dir, storage, resource)
}

#[tokio::test]
async fn import_publishes_once_and_keeps_the_original_files() {
    let (_dir, storage, resource) = fixture().await;
    assert!(
        storage::migrate_certificate_snapshot(&storage, "ca", NAME)
            .await
            .unwrap()
    );
    let old_key = storage::site_private_key("ca", NAME);
    assert_eq!(
        storage.load(&old_key).await.unwrap(),
        resource.private_key_pem
    );
    storage.delete(&old_key).await.unwrap();
    assert!(
        !storage::migrate_certificate_snapshot(&storage, "ca", NAME)
            .await
            .unwrap()
    );
    let loaded = storage::load_certificate(&storage, "ca", NAME)
        .await
        .unwrap();
    assert_eq!(loaded.certificate_pem, resource.certificate_pem);
    assert_eq!(loaded.private_key_pem, resource.private_key_pem);
}

#[tokio::test]
async fn import_rejects_partial_or_mismatched_data_without_publishing() {
    let (_dir, storage, _) = fixture().await;
    let key = storage::site_private_key("ca", NAME);
    storage.delete(&key).await.unwrap();
    assert!(
        storage::migrate_certificate_snapshot(&storage, "ca", NAME)
            .await
            .is_err()
    );
    let other = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    storage
        .store(&key, other.signing_key.serialize_pem().as_bytes())
        .await
        .unwrap();
    assert!(
        storage::migrate_certificate_snapshot(&storage, "ca", NAME)
            .await
            .is_err()
    );
    assert!(
        !storage
            .exists(&storage::site_snapshot_key("ca", NAME))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn import_preserves_a_malformed_snapshot_for_diagnosis() {
    let (_dir, storage, _) = fixture().await;
    let key = storage::site_snapshot_key("ca", NAME);
    storage.store(&key, b"broken").await.unwrap();
    assert!(
        storage::migrate_certificate_snapshot(&storage, "ca", NAME)
            .await
            .is_err()
    );
    assert_eq!(storage.load(&key).await.unwrap(), b"broken");
}

#[tokio::test]
async fn import_refuses_revoked_and_pending_leaves() {
    let (_dir, storage, resource) = fixture().await;
    let leaf = storage::resource_leaf_hash(&resource).unwrap();
    for confirmed in [false, true] {
        storage::store_revocation(&storage, &leaf, confirmed)
            .await
            .unwrap();
        assert!(
            storage::migrate_certificate_snapshot(&storage, "ca", NAME)
                .await
                .is_err()
        );
        assert!(
            !storage
                .exists(&storage::site_snapshot_key("ca", NAME))
                .await
                .unwrap()
        );
        assert_eq!(
            storage::load_revocation(&storage, &leaf)
                .await
                .unwrap()
                .unwrap()
                .confirmed,
            confirmed
        );
    }
}
