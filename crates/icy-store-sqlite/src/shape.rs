//! Whether the log tables are still the ones icy made, and whether they keep what icy writes.
//!
//! SQLite reads its table definitions from the database file. Someone who can write that file can
//! redefine a table so that it drops or changes entries without an error. So icy compares the
//! definitions, and reads each new entry back before signing a receipt for it.

use std::collections::BTreeMap;

use sqlx::sqlite::SqliteRow;
use sqlx::{AssertSqlSafe, Column, Row, SqliteConnection};

use crate::{SqliteStore, StoreError};

const LOG_TABLES: [&str; 4] = ["audit_log", "call_outcomes", "receipts", "receipt_details"];

/// Tables, indexes, views and triggers by type and name, with the table each is on and its SQL.
#[derive(Clone, Debug)]
pub(crate) struct Shape(BTreeMap<(String, String), (String, Option<String>)>);

/// How a database differs from what this version of icy makes.
#[derive(Debug, Default)]
pub(crate) struct Differences {
    /// These can drop or change entries. icy signs nothing until they are gone.
    pub changed: Vec<String>,
    /// Protections against mistakes that are gone. They can't make icy sign something false.
    pub missing: Vec<String>,
}

impl Differences {
    pub(crate) fn refuse_changed(&self) -> Result<(), StoreError> {
        if self.changed.is_empty() {
            return Ok(());
        }
        Err(StoreError::CorruptData(self.changed.join(" ")))
    }
}

impl Shape {
    /// What this version of icy makes.
    pub(crate) async fn expected() -> Result<Self, StoreError> {
        let plain = SqliteStore::open_in_memory().await?;
        let shape = Self::read(&mut *plain.pool.acquire().await?).await?;
        plain.close().await;
        Ok(shape)
    }

    pub(crate) async fn read(conn: &mut SqliteConnection) -> Result<Self, StoreError> {
        let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT type, name, tbl_name, sql FROM sqlite_master \
             UNION ALL SELECT type, name, tbl_name, sql FROM sqlite_temp_master",
        )
        .fetch_all(conn)
        .await?;
        Ok(Self(
            rows.into_iter()
                .map(|(kind, name, table, sql)| ((kind, name), (table, sql)))
                .collect(),
        ))
    }

    pub(crate) fn has_table(&self, name: &str) -> bool {
        self.0.contains_key(&("table".to_owned(), name.to_owned()))
    }

    /// Compares `found` with this one. Tables that aren't part of the log may differ, but every
    /// trigger counts: one on another table can write to the log.
    pub(crate) fn differences(&self, found: &Self) -> Differences {
        let mut differences = Differences::default();
        for ((kind, name), (table, sql)) in &self.0 {
            let on_log = LOG_TABLES.contains(&table.as_str());
            if !on_log && kind != "trigger" {
                continue;
            }
            match found.0.get(&(kind.clone(), name.clone())) {
                Some(now) if now == &(table.clone(), sql.clone()) => {}
                None if kind != "table" => differences.missing.push(format!(
                    "The {kind} {name}, which icy made, was removed. To put it back, run this in \
                     the database: {};",
                    sql.as_deref().unwrap_or_default()
                )),
                _ => differences.changed.push(format!(
                    "The {kind} {name} in the database isn't as icy made it. Put back a backup from \
                     before the change."
                )),
            }
        }
        for ((kind, name), (table, sql)) in &found.0 {
            if self.0.contains_key(&(kind.clone(), name.clone())) {
                continue;
            }
            let harmless = match kind.as_str() {
                "table" | "view" => true,
                "index" => {
                    let text = format!("{table} {}", sql.as_deref().unwrap_or_default());
                    let text = text.to_ascii_lowercase();
                    !LOG_TABLES.iter().any(|log| text.contains(log))
                        || sql.as_deref().is_some_and(is_plain_index)
                }
                _ => false,
            };
            if !harmless {
                differences.changed.push(format!(
                    "icy didn't make the {kind} {name} in the database. If you added it, remove it \
                     with: DROP {} \"{}\";",
                    kind.to_uppercase(),
                    name.replace('"', "\"\"")
                ));
            }
        }
        differences
    }
}

/// Whether an index only lists columns. A unique one can refuse entries, and one with an expression
/// or a condition can make adding them fail.
fn is_plain_index(sql: &str) -> bool {
    let mut words = sql.split_whitespace().map(str::to_ascii_lowercase);
    if words.next().as_deref() != Some("create") || words.next().as_deref() != Some("index") {
        return false;
    }
    let Some((_, columns)) = sql.split_once('(') else {
        return false;
    };
    let Some(columns) = columns.trim_end().strip_suffix(')') else {
        return false;
    };
    columns.split(',').all(|column| {
        let mut words = column.split_whitespace();
        let name = words.next().unwrap_or_default();
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let order = words.next().map(str::to_ascii_lowercase);
        !name.is_empty()
            && name.chars().all(plain)
            && matches!(order.as_deref(), None | Some("asc" | "desc"))
            && words.next().is_none()
    })
}

/// A value icy writes to a log table.
#[derive(Clone, Debug)]
pub(crate) enum Cell {
    Text(String),
    Number(i64),
    Empty,
}

impl From<&str> for Cell {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<String> for Cell {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<i64> for Cell {
    fn from(number: i64) -> Self {
        Self::Number(number)
    }
}

impl<T: Into<Self>> From<Option<T>> for Cell {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Empty, Into::into)
    }
}

impl Cell {
    fn is_in(&self, row: &SqliteRow, column: usize) -> bool {
        // A value of another type is an error, so it doesn't match either.
        match self {
            Self::Text(text) => row
                .try_get::<Option<String>, _>(column)
                .is_ok_and(|found| found.as_ref() == Some(text)),
            Self::Number(number) => row
                .try_get::<Option<i64>, _>(column)
                .is_ok_and(|found| found == Some(*number)),
            Self::Empty => row
                .try_get_raw(column)
                .is_ok_and(|value| sqlx::ValueRef::is_null(&value)),
        }
    }
}

/// Adds one row to `table` and reads it back. Returns the number it got in the column `key`.
///
/// `row` names every other column. Fails unless exactly one row was added and each column holds
/// exactly what was given, so the caller must undo its transaction then.
pub(crate) async fn insert_exactly(
    conn: &mut SqliteConnection,
    table: &'static str,
    key: &'static str,
    row: &[(&'static str, Cell)],
) -> Result<i64, StoreError> {
    let columns: Vec<&str> = row.iter().map(|(column, _)| *column).collect();
    let marks = vec!["?"; row.len()].join(", ");
    // Built from constants only.
    let sql = format!(
        "INSERT INTO {table} ({}) VALUES ({marks})",
        columns.join(", ")
    );
    let mut query = sqlx::query(AssertSqlSafe(sql));
    for (_, cell) in row {
        query = match cell {
            Cell::Text(text) => query.bind(text),
            Cell::Number(number) => query.bind(number),
            Cell::Empty => query.bind(None::<String>),
        };
    }
    let added = query.execute(&mut *conn).await?;
    let id = added.last_insert_rowid();

    let sql = format!("SELECT * FROM {table} WHERE {key} = ?1");
    let saved = sqlx::query(AssertSqlSafe(sql))
        // A statement kept from before has the columns of before.
        .persistent(false)
        .bind(id)
        .fetch_all(conn)
        .await?;
    let exact = match saved.as_slice() {
        [saved] if added.rows_affected() == 1 => {
            let has = |name: &str, cell: &Cell| {
                let mut found = saved.columns().iter().filter(|at| at.name() == name);
                found
                    .next()
                    .is_some_and(|at| cell.is_in(saved, at.ordinal()))
            };
            let extra = usize::from(!columns.contains(&key));
            saved.columns().len() == row.len() + extra
                && has(key, &Cell::Number(id))
                && row.iter().all(|(name, cell)| has(name, cell))
        }
        _ => false,
    };
    if !exact {
        return Err(StoreError::CorruptData(format!(
            "{table} didn't keep an entry as icy wrote it. The database was changed or damaged; run \
             icy audit verify"
        )));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{Cell, insert_exactly, is_plain_index};
    use crate::SqliteStore;

    /// The definitions are compared as well. This must hold even if that were fooled.
    #[tokio::test]
    async fn an_entry_that_is_not_kept_exactly_is_an_error() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        let mut conn = store.pool().acquire().await.expect("connection");
        let row: [(_, Cell); 3] = [("a", "one".into()), ("b", 2.into()), ("c", Cell::Empty)];
        for (table, kept) in [
            (
                "t (id INTEGER PRIMARY KEY, a TEXT, b INTEGER, c TEXT)",
                true,
            ),
            ("t (id INTEGER PRIMARY KEY, a TEXT, b TEXT, c TEXT)", false),
            (
                "t (id INTEGER PRIMARY KEY, a TEXT, b INTEGER, c TEXT, d DEFAULT 1)",
                false,
            ),
            (
                "t (id INTEGER PRIMARY KEY, a TEXT UNIQUE ON CONFLICT IGNORE, b INTEGER, c TEXT)",
                false,
            ),
            ("t (id INTEGER, a TEXT, b INTEGER, c TEXT)", false),
        ] {
            for sql in [
                "DROP TABLE IF EXISTS t".to_owned(),
                format!("CREATE TABLE {table}"),
            ] {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(&mut *conn)
                    .await
                    .expect("table");
            }
            let first = insert_exactly(&mut conn, "t", "id", &row).await;
            let second = insert_exactly(&mut conn, "t", "id", &row).await;
            assert_eq!(first.is_ok() && second.is_ok(), kept, "{table}");
        }
        for change in [
            "UPDATE t SET a = 'two' WHERE rowid = NEW.rowid",
            "UPDATE t SET c = '' WHERE rowid = NEW.rowid",
            "DELETE FROM t WHERE rowid = NEW.rowid",
        ] {
            let sql = format!(
                "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b INTEGER, c TEXT); \
                 CREATE TRIGGER planted AFTER INSERT ON t BEGIN {change}; END"
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut *conn)
                .await
                .expect("trigger");
            let added = insert_exactly(&mut conn, "t", "id", &row).await;
            assert!(added.is_err(), "{change}");
        }
    }

    #[test]
    fn only_plain_indexes_are_harmless() {
        for sql in [
            "CREATE INDEX mine ON audit_log (agent_id)",
            "create index mine on audit_log(agent_id DESC, created_at)",
        ] {
            assert!(is_plain_index(sql), "{sql}");
        }
        for sql in [
            "CREATE UNIQUE INDEX mine ON audit_log (agent_id)",
            "CREATE INDEX mine ON audit_log (agent_id) WHERE agent_id = 'x'",
            "CREATE INDEX mine ON audit_log (json(agent_id))",
            "CREATE INDEX mine ON audit_log (agent_id COLLATE NOCASE)",
            "CREATE INDEX mine ON audit_log ('agent_id')",
            "CREATE INDEX \"a(b\" ON audit_log (agent_id) WHERE (1)",
        ] {
            assert!(!is_plain_index(sql), "{sql}");
        }
    }
}
