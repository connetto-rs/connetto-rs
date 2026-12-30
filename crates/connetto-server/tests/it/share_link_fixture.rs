use connetto_core::Cursor;
use connetto_core::auth::{Principal, ShareLinkKey};
use connetto_core::messages::SnapshotPatch;
use connetto_server::SnapshotPage;
use connetto_test_harness::Fixture;
use connetto_test_harness::share_links::ShareFixture;
use rosetta_uuid::Uuid;

pub(crate) const FIRST: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#;
pub(crate) const SECOND: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#;

pub(crate) fn link(number: u128) -> ShareLinkKey {
    ShareLinkKey {
        namespace_id: uuid::Uuid::from_u128(0xa18f_0000_0000_4000_8000_0000_0000_0000).into(),
        id: uuid::Uuid::from_u128(0xa18f_0000_0000_4000_8002_0000_0000_0000 + number).into(),
    }
}

pub(crate) fn resource(number: u128) -> Uuid {
    uuid::Uuid::from_u128(0xa18f_0000_0000_4000_8001_0000_0000_0000 + number).into()
}

/// The share links `caller` holds, each as its key's JSON.
pub(crate) fn keys_of(caller: &Principal) -> Vec<String> {
    caller
        .capabilities()
        .iter()
        .map(|key| serde_json::to_string(key.key()).expect("share link"))
        .collect()
}

/// One page inserting a row of `table (id INT PRIMARY KEY, label TEXT)` whose
/// label is the keys `caller` holds, so a delivered page says which set it
/// was read for.
pub(crate) fn keys_page(table: &str, caller: &Principal) -> SnapshotPage {
    use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};
    let insert = Insert::<_, String, Vec<u8>>::from(SimpleTable::new(
        table,
        &[("id", ""), ("label", "")],
        &[0],
    ))
    .set(0, Value::Integer(1))
    .expect("set id")
    .set(1, Value::Text(keys_of(caller).join(",")))
    .expect("set label");
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(insert)
        .build();
    let bytes = u64::try_from(patchset.len()).expect("a page length fits u64");
    SnapshotPage {
        patchset,
        cursor: Cursor::new(Vec::new()),
        next: None,
        filled: false,
        widest_row: bytes,
        rows: 1,
        bytes,
    }
}

/// The keys a [`keys_page`] delivered in `patch` was read under.
pub(crate) fn page_keys(patch: &SnapshotPatch) -> String {
    use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
    let bytes = zstd::decode_all(patch.patchset_zstd.as_slice()).expect("zstd");
    let ParsedDiffSet::Patchset(set) = ParsedDiffSet::parse(&bytes).expect("a patchset") else {
        panic!("a snapshot page is a patchset");
    };
    let mut ops = set.iter();
    let (Some(PatchsetOp::Insert { values, .. }), None) = (ops.next(), ops.next()) else {
        panic!("a keys page inserts one row");
    };
    let Value::Text(label) = &values[1] else {
        panic!("the label carries the keys");
    };
    label.clone()
}

pub(crate) fn catalog(application: &str) -> String {
    connetto_server::schema::engine_ddl::<connetto_test_harness::ConnettoDefaults>(application)
}

pub(crate) fn grant_event(
    resource_number: u128,
    link_number: u128,
    sequence: u32,
) -> subql::PgChangeEvent {
    use pg_walstream::{ChangeEvent, ColumnValue, Lsn, RowData};
    use subql::{PgChangeEvent, PgCommitPosition, PgLsn, PgXid};
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    let grantee = link(link_number);
    let row = RowData::from_pairs(vec![
        (
            "resource_namespace_id",
            ColumnValue::text(&shares.namespace_id.to_string()),
        ),
        (
            "resource_id",
            ColumnValue::text(&resource(resource_number).to_string()),
        ),
        ("resource_kind", ColumnValue::text("ownable")),
        (
            "organization_namespace_id",
            ColumnValue::text(&shares.namespace_id.to_string()),
        ),
        (
            "organization_id",
            ColumnValue::text(&shares.organization_id.to_string()),
        ),
        (
            "grantee_namespace_id",
            ColumnValue::text(&grantee.namespace_id.to_string()),
        ),
        ("grantee_id", ColumnValue::text(&grantee.id.to_string())),
        ("grantee_kind", ColumnValue::text("link")),
        ("role", ColumnValue::text("reader")),
        ("expires_at", ColumnValue::Null),
        ("resource_archived", ColumnValue::text("f")),
    ]);
    PgChangeEvent::new(
        ChangeEvent::insert("public", "grants", 2, row, Lsn::new(u64::from(sequence))),
        PgCommitPosition::new(PgLsn(u64::from(sequence)), PgXid(sequence), 1),
    )
}

pub(crate) async fn seed(fixture: &Fixture) -> ShareFixture {
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    shares.seed(fixture.admin()).await;
    for number in 1..=5 {
        shares.link(fixture.admin(), link(number)).await;
        shares.resource(fixture.admin(), resource(number)).await;
        shares
            .grant(
                fixture.admin(),
                resource(number),
                link(number),
                connetto_schema::authz_role::Role::Reader,
            )
            .await;
    }
    shares
}
