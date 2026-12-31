use std::collections::HashMap;

use diesel::connection::SimpleConnection;
use diesel::{ExpressionMethods, QueryDsl, RunQueryDsl, SqliteConnection};

use crate::{ClientError, quote_ident};

diesel::table! {
    _connetto_overlays (logical) {
        logical -> Text,
        physical -> Text,
        overlay -> Text,
    }
}

diesel::table! {
    _connetto_overlay_tags (tbl, key) {
        tbl -> Text,
        key -> Text,
        writer -> Nullable<Text>,
        seq -> Nullable<BigInt>,
        dirty -> Bool,
    }
}

pub(crate) const DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_overlays \
    (logical TEXT PRIMARY KEY NOT NULL, physical TEXT NOT NULL, overlay TEXT NOT NULL UNIQUE); \
    CREATE TABLE IF NOT EXISTS _connetto_overlay_tags \
    (tbl TEXT NOT NULL, key TEXT NOT NULL, writer TEXT, seq INTEGER, dirty INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tbl, key))";

pub(crate) fn install(
    database: &mut SqliteConnection,
    layout: Option<&connetto_core::schema::SharedLayout>,
) -> Result<(), ClientError> {
    database.batch_execute(DDL)?;
    diesel::delete(_connetto_overlays::table).execute(database)?;
    if let Some(layout) = layout {
        for entry in layout.overlays() {
            diesel::insert_into(_connetto_overlays::table)
                .values((
                    _connetto_overlays::logical.eq(entry.logical()),
                    _connetto_overlays::physical.eq(entry.physical()),
                    _connetto_overlays::overlay.eq(entry.overlay()),
                ))
                .execute(database)?;
        }
    }
    Ok(())
}

pub(crate) fn names(database: &mut SqliteConnection) -> Result<Vec<String>, ClientError> {
    Ok(_connetto_overlays::table
        .select(_connetto_overlays::overlay)
        .load(database)?)
}

pub(crate) fn assign_pending(
    database: &mut SqliteConnection,
    writer: &str,
    sequence: i64,
) -> Result<(), ClientError> {
    prune_dirty(database)?;
    diesel::update(_connetto_overlay_tags::table.filter(_connetto_overlay_tags::dirty))
        .set((
            _connetto_overlay_tags::writer.eq(writer),
            _connetto_overlay_tags::seq.eq(sequence),
            _connetto_overlay_tags::dirty.eq(false),
        ))
        .execute(database)?;
    Ok(())
}

fn delete_rows(
    database: &mut SqliteConnection,
    rows: Vec<(String, String)>,
) -> Result<(), ClientError> {
    for (table, key) in rows {
        database.batch_execute(&format!(
            "DELETE FROM main.{} WHERE {key}",
            quote_ident(&table)
        ))?;
        diesel::delete(
            _connetto_overlay_tags::table
                .filter(_connetto_overlay_tags::tbl.eq(table))
                .filter(_connetto_overlay_tags::key.eq(key)),
        )
        .execute(database)?;
    }
    Ok(())
}

pub(crate) fn drop_through(
    database: &mut SqliteConnection,
    writer: &str,
    sequence: i64,
) -> Result<(), ClientError> {
    let rows = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::writer.eq(writer))
        .filter(_connetto_overlay_tags::seq.le(sequence))
        .filter(_connetto_overlay_tags::dirty.eq(false))
        .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
        .load(database)?;
    diesel::update(
        _connetto_overlay_tags::table
            .filter(_connetto_overlay_tags::writer.eq(writer))
            .filter(_connetto_overlay_tags::seq.le(sequence))
            .filter(_connetto_overlay_tags::dirty),
    )
    .set((
        _connetto_overlay_tags::writer.eq(None::<&str>),
        _connetto_overlay_tags::seq.eq(None::<i64>),
    ))
    .execute(database)?;
    delete_rows(database, rows)
}

/// The overlay rows the shared-table rows of `patch` replace, each as its
/// overlay table and the key clause its tag holds.
pub(crate) fn patched_keys(
    database: &mut SqliteConnection,
    config: &crate::ClientConfig,
    patch: &crate::holdings::ParsedPatch,
) -> Result<Vec<(String, String)>, ClientError> {
    let Some(layout) = config.shared_layout.as_deref() else {
        return Ok(Vec::new());
    };
    let mut overlay_keys: HashMap<&str, Vec<String>> = HashMap::new();
    let mut keys = Vec::new();
    for operation in patch.iter() {
        let table = operation.table().name();
        let Some(entry) = layout
            .overlays()
            .iter()
            .find(|entry| entry.logical().eq_ignore_ascii_case(table))
        else {
            continue;
        };
        let overlay = entry.overlay();
        if !overlay_keys.contains_key(overlay) {
            let columns = crate::outbox::columns(database, "main", overlay)?;
            let key_names = crate::outbox::key_columns(&columns)
                .into_iter()
                .map(|column| quote_ident(&column.name))
                .collect();
            overlay_keys.insert(overlay, key_names);
        }
        let clause = overlay_keys[overlay]
            .iter()
            .zip(operation.primary_key())
            .map(|(name, value)| format!("{name} IS {}", crate::holdings::key_literal(&value)))
            .collect::<Vec<_>>()
            .join(" AND ");
        keys.push((overlay.to_owned(), format!("({clause})")));
    }
    Ok(keys)
}

/// Drop the overlay rows `writer`'s entries through `sequence` tagged under
/// `keys`, detaching the tags a later unsent write keeps. `noted` sees each
/// tagged row before it goes.
pub(crate) fn drop_keys(
    database: &mut SqliteConnection,
    writer: &str,
    sequence: i64,
    keys: &[(String, String)],
    mut noted: impl FnMut(&mut SqliteConnection, &str, &str) -> Result<(), ClientError>,
) -> Result<(), ClientError> {
    let tagged: Vec<(String, String, bool)> = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::writer.eq(writer))
        .filter(_connetto_overlay_tags::seq.le(sequence))
        .select((
            _connetto_overlay_tags::tbl,
            _connetto_overlay_tags::key,
            _connetto_overlay_tags::dirty,
        ))
        .load(database)?;
    let mut rows = Vec::new();
    for (table, key, dirty) in tagged {
        if !keys
            .iter()
            .any(|(overlay, clause)| *overlay == table && *clause == key)
        {
            continue;
        }
        noted(database, &table, &key)?;
        if dirty {
            diesel::update(
                _connetto_overlay_tags::table
                    .filter(_connetto_overlay_tags::tbl.eq(&table))
                    .filter(_connetto_overlay_tags::key.eq(&key)),
            )
            .set((
                _connetto_overlay_tags::writer.eq(None::<&str>),
                _connetto_overlay_tags::seq.eq(None::<i64>),
            ))
            .execute(database)?;
        } else {
            rows.push((table, key));
        }
    }
    delete_rows(database, rows)
}

pub(crate) fn drop_entry(
    database: &mut SqliteConnection,
    writer: &str,
    sequence: i64,
) -> Result<(), ClientError> {
    let rows = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::writer.eq(writer))
        .filter(_connetto_overlay_tags::seq.eq(sequence))
        .filter(_connetto_overlay_tags::dirty.eq(false))
        .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
        .load(database)?;
    diesel::update(
        _connetto_overlay_tags::table
            .filter(_connetto_overlay_tags::writer.eq(writer))
            .filter(_connetto_overlay_tags::seq.eq(sequence))
            .filter(_connetto_overlay_tags::dirty),
    )
    .set((
        _connetto_overlay_tags::writer.eq(None::<&str>),
        _connetto_overlay_tags::seq.eq(None::<i64>),
    ))
    .execute(database)?;
    delete_rows(database, rows)
}

pub(crate) fn drop_unqueued(database: &mut SqliteConnection) -> Result<(), ClientError> {
    let rows = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::writer.is_null())
        .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
        .load(database)?;
    delete_rows(database, rows)?;
    diesel::update(_connetto_overlay_tags::table.filter(_connetto_overlay_tags::dirty))
        .set(_connetto_overlay_tags::dirty.eq(false))
        .execute(database)?;
    Ok(())
}

pub(crate) fn drop_writer(
    database: &mut SqliteConnection,
    writer: &str,
) -> Result<(), ClientError> {
    let rows = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::writer.eq(writer))
        .filter(_connetto_overlay_tags::dirty.eq(false))
        .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
        .load(database)?;
    diesel::update(
        _connetto_overlay_tags::table
            .filter(_connetto_overlay_tags::writer.eq(writer))
            .filter(_connetto_overlay_tags::dirty),
    )
    .set((
        _connetto_overlay_tags::writer.eq(None::<&str>),
        _connetto_overlay_tags::seq.eq(None::<i64>),
    ))
    .execute(database)?;
    delete_rows(database, rows)
}

pub(crate) fn rekey(
    database: &mut SqliteConnection,
    from: &str,
    to: &str,
) -> Result<(), ClientError> {
    diesel::update(_connetto_overlay_tags::table.filter(_connetto_overlay_tags::writer.eq(from)))
        .set(_connetto_overlay_tags::writer.eq(to))
        .execute(database)?;
    Ok(())
}

pub(crate) fn move_entry(
    database: &mut SqliteConnection,
    from: &str,
    original: i64,
    to: &str,
    sequence: i64,
) -> Result<(), ClientError> {
    diesel::update(
        _connetto_overlay_tags::table
            .filter(_connetto_overlay_tags::writer.eq(from))
            .filter(_connetto_overlay_tags::seq.eq(original)),
    )
    .set((
        _connetto_overlay_tags::writer.eq(to),
        _connetto_overlay_tags::seq.eq(sequence),
    ))
    .execute(database)?;
    Ok(())
}

pub(crate) fn clear(database: &mut SqliteConnection) -> Result<(), ClientError> {
    for name in names(database)? {
        database.batch_execute(&format!("DELETE FROM main.{}", quote_ident(&name)))?;
    }
    diesel::delete(_connetto_overlay_tags::table).execute(database)?;
    Ok(())
}

fn prune_dirty(database: &mut SqliteConnection) -> Result<(), ClientError> {
    #[derive(diesel::QueryableByName)]
    struct Present {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        present: bool,
    }
    let rows: Vec<(String, String)> = _connetto_overlay_tags::table
        .filter(_connetto_overlay_tags::dirty)
        .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
        .load(database)?;
    for (table, key) in rows {
        let exists = diesel::sql_query(format!(
            "SELECT EXISTS(SELECT 1 FROM main.{} WHERE {key}) AS present",
            quote_ident(&table)
        ))
        .get_result::<Present>(database)?
        .present;
        if !exists {
            diesel::delete(
                _connetto_overlay_tags::table
                    .filter(_connetto_overlay_tags::tbl.eq(table))
                    .filter(_connetto_overlay_tags::key.eq(key)),
            )
            .execute(database)?;
        }
    }
    Ok(())
}
