//! Calendars and address books of mailboxes, in Radicale's own storage
//! ("multifilesystem", as Radicale 3.5 writes it): one folder per mailbox
//! under `<storage>/collection-root/<address>/`, and in it one folder per
//! calendar or address book, with its settings in `.Radicale.props` (a JSON
//! object) and one file per event or contact. Names that start with a dot
//! are Radicale's own and never collections or items.
//!
//! These functions only change files. The agent runs them as Radicale's
//! user, holding Radicale's own lock (`.Radicale.lock` in the storage
//! folder, taken with flock), so neither sees the other's half-done work.
//! Every change is a rename of a folder or a file prepared under a name
//! Radicale skips (`.Radicale.tmp-...`).

use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// The folder under the storage folder that holds every mailbox's folder.
pub const COLLECTION_ROOT: &str = "collection-root";
/// Where Radicale keeps item caches when told to keep them apart.
pub const COLLECTION_CACHE: &str = "collection-cache";
/// A collection's settings.
pub const PROPS: &str = ".Radicale.props";
/// Radicale's lock, in the storage folder.
pub const LOCK: &str = ".Radicale.lock";
/// The beginning Radicale skips in folder and file names.
const TMP: &str = ".Radicale.tmp-";
const MAX_PROPS_BYTES: u64 = 1 << 20;
/// At most this many calendars and address books per mailbox.
pub const MAX_COLLECTIONS: usize = 100;
/// The color of an address book, as Radicale's own web page keeps it.
const ADDRESSBOOK_COLOR: &str = "{http://inf-it.com/ns/ab/}addressbook-color";

/// What the person asked for cannot be done; the text is written for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn refused<T>(msg: &str) -> Result<T> {
    Err(Box::new(Refused(msg.to_string())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DavAction {
    List,
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DavKind {
    Calendar,
    Addressbook,
}

/// A calendar or address book as the panel shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavCollection {
    pub id: String,
    /// calendar, addressbook, subscription (a calendar read from elsewhere)
    /// or other.
    pub kind: String,
    pub name: String,
    pub description: String,
    pub color: String,
    /// For calendars: what it may hold (VEVENT, VTODO, VJOURNAL).
    pub components: Vec<String>,
    /// Events or contacts, and their size.
    pub items: u64,
    pub bytes: u64,
}

/// What the agent's helper does as Radicale's user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreOp {
    List {
        user: String,
    },
    Create {
        user: String,
        id: String,
        kind: DavKind,
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        color: String,
    },
    Update {
        user: String,
        id: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        color: Option<String>,
    },
    Delete {
        user: String,
        id: String,
    },
    /// Removes everything of these mailboxes: they are gone, or their
    /// address starts over with another mailbox.
    Purge {
        users: Vec<String>,
    },
}

impl StoreOp {
    /// Only listing leaves the files as they are.
    pub fn writes(&self) -> bool {
        !matches!(self, StoreOp::List { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreRequest {
    /// Radicale's [storage] filesystem_folder.
    pub storage: String,
    pub op: StoreOp,
}

/// The helper's answer: what it did, or why not. A refusal's text is
/// written for the person who asked; any other error's is for the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreReply {
    pub ok: bool,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub refused: bool,
    #[serde(default)]
    pub error: String,
}

impl StoreReply {
    pub fn from_result(r: Result<Value>) -> Self {
        match r {
            Ok(result) => StoreReply {
                ok: true,
                result,
                refused: false,
                error: String::new(),
            },
            Err(e) => StoreReply {
                ok: false,
                result: Value::Null,
                refused: e.is::<Refused>(),
                error: e.to_string(),
            },
        }
    }
}

/// What a panel request asks of the storage, checked before anything runs.
pub fn store_op(
    email: &str,
    action: DavAction,
    kind: Option<DavKind>,
    id: Option<&str>,
    name: Option<&str>,
    description: Option<&str>,
    color: Option<&str>,
) -> Result<StoreOp> {
    check_user(email)?;
    let user = email.to_string();
    let id = || -> Result<String> {
        let id = id.unwrap_or("");
        check_id(id)?;
        Ok(id.to_string())
    };
    Ok(match action {
        DavAction::List => StoreOp::List { user },
        DavAction::Create => {
            let Some(kind) = kind else {
                return refused("say whether it is a calendar or an address book");
            };
            let id = id()?;
            if !valid_new_id(&id) {
                return refused("invalid calendar or address book ID");
            }
            StoreOp::Create {
                user,
                id,
                kind,
                name: check_name(name.unwrap_or(""))?,
                description: check_description(description.unwrap_or(""))?,
                color: check_color(color.unwrap_or(""))?,
            }
        }
        DavAction::Update => {
            if name.is_none() && description.is_none() && color.is_none() {
                return refused("nothing to change");
            }
            let name = name.map(check_name).transpose()?;
            let description = description.map(check_description).transpose()?;
            let color = color.map(check_color).transpose()?;
            StoreOp::Update {
                user,
                id: id()?,
                name,
                description,
                color,
            }
        }
        DavAction::Delete => StoreOp::Delete { user, id: id()? },
    })
}

/// Runs one operation on the storage folder. The caller holds the lock.
pub fn run(storage: &Path, op: &StoreOp) -> Result<Value> {
    Ok(match op {
        StoreOp::List { user } => serde_json::json!({ "collections": list(storage, user)? }),
        StoreOp::Create {
            user,
            id,
            kind,
            name,
            description,
            color,
        } => {
            let created = create(storage, user, id, *kind, name, description, color)?;
            serde_json::json!({ "id": id, "created": created })
        }
        StoreOp::Update {
            user,
            id,
            name,
            description,
            color,
        } => {
            update(
                storage,
                user,
                id,
                name.as_deref(),
                description.as_deref(),
                color.as_deref(),
            )?;
            serde_json::json!({ "id": id })
        }
        StoreOp::Delete { user, id } => {
            serde_json::json!({ "id": id, "deleted": delete(storage, user, id)? })
        }
        StoreOp::Purge { users } => serde_json::json!({ "purged": purge(storage, users)? }),
    })
}

/// A mailbox address as Radicale names its folder: the login, lowercased.
pub fn valid_user(user: &str) -> bool {
    user.len() <= 254
        && user.bytes().filter(|&b| b == b'@').count() == 1
        && !user.starts_with('@')
        && !user.ends_with('@')
        && user
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase() && b != b'/' && b != b'\\')
        && safe_component(user)
}

/// Radicale's own rule for a folder or file name it uses, plus no control
/// characters: not empty, no "/", not "." or "..", not starting with "." and
/// not ending with "~".
pub fn safe_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('/')
        && !name.starts_with('.')
        && !name.ends_with('~')
        && !name.chars().any(char::is_control)
}

/// The ID of a collection the panel makes: a random UUID in lowercase.
pub fn valid_new_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

fn check_user(user: &str) -> Result<()> {
    if valid_user(user) {
        Ok(())
    } else {
        refused("invalid mailbox address")
    }
}

fn check_id(id: &str) -> Result<()> {
    if safe_component(id) {
        Ok(())
    } else {
        refused("invalid calendar or address book")
    }
}

fn check_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return refused("a name needs 1 to 100 characters, on one line");
    }
    Ok(name.to_string())
}

fn check_description(text: &str) -> Result<String> {
    let text = text.trim();
    if text.chars().count() > 1000 || text.chars().any(|c| c.is_control() && c != '\n') {
        return refused(
            "a description has at most 1000 characters, and no control characters but line breaks",
        );
    }
    Ok(text.to_string())
}

/// "", "#rrggbb" or "#rrggbbaa"; kept as "#rrggbbaa", as calendar apps do.
fn check_color(color: &str) -> Result<String> {
    let color = color.trim().to_ascii_lowercase();
    if color.is_empty() {
        return Ok(color);
    }
    let hex = color.strip_prefix('#').unwrap_or("");
    if !(hex.len() == 6 || hex.len() == 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return refused("a color looks like #3a87ad");
    }
    Ok(if hex.len() == 6 {
        format!("#{hex}ff")
    } else {
        color
    })
}

/// The address owning each line of a Dovecot passwd-file, by account UID.
/// The first line of an address wins, as in Dovecot.
pub fn passwd_owners(text: &str) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split(':');
        let (Some(addr), Some(_), Some(uid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        let addr = addr.trim().to_ascii_lowercase();
        if addr.is_empty() || addr.starts_with('#') {
            continue;
        }
        if let Ok(uid) = uid.trim().parse::<u32>() {
            out.entry(addr).or_insert(uid);
        }
    }
    out
}

/// The addresses among `addrs` that start over as mailboxes of the account
/// with this UID: Dovecot has no line for them, or another account's.
pub fn starting_over(owners: &BTreeMap<String, u32>, uid: u32, addrs: &[String]) -> Vec<String> {
    addrs
        .iter()
        .filter(|a| owners.get(a.as_str()) != Some(&uid))
        .cloned()
        .collect()
}

/// The addresses Dovecot gives to the account with this UID.
pub fn owned_by(owners: &BTreeMap<String, u32>, uid: u32) -> Vec<String> {
    owners
        .iter()
        .filter(|(_, &u)| u == uid)
        .map(|(a, _)| a.clone())
        .collect()
}

/// The addresses of Dovecot passwd-file lines, lowercased.
pub fn line_addresses(lines: &str) -> Vec<String> {
    lines
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(a, _)| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty() && !a.starts_with('#'))
        .collect()
}

fn principal(storage: &Path, user: &str) -> std::path::PathBuf {
    storage.join(COLLECTION_ROOT).join(user)
}

/// Whether path is a folder, not following a link. A link where a folder
/// should be is refused: Radicale never makes one.
fn is_dir(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(format!("{} is not a folder", path.display()).into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Lists a mailbox's calendars and address books.
pub fn list(storage: &Path, user: &str) -> Result<Vec<DavCollection>> {
    check_user(user)?;
    let dir = principal(storage, user);
    if !is_dir(&dir)? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if !safe_component(&id) || !entry.file_type()?.is_dir() {
            continue;
        }
        out.push(read_collection(&entry.path(), &id)?);
        if out.len() >= 4 * MAX_COLLECTIONS {
            break;
        }
    }
    let order = |k: &str| match k {
        "calendar" => 0,
        "subscription" => 1,
        "addressbook" => 2,
        _ => 3,
    };
    out.sort_by(|a, b| {
        (order(&a.kind), a.name.to_lowercase(), &a.id).cmp(&(
            order(&b.kind),
            b.name.to_lowercase(),
            &b.id,
        ))
    });
    Ok(out)
}

fn read_collection(dir: &Path, id: &str) -> Result<DavCollection> {
    let props = read_props(dir).unwrap_or_default();
    let get = |k: &str| {
        props
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let kind = match get("tag").as_str() {
        "VCALENDAR" => "calendar",
        "VADDRESSBOOK" => "addressbook",
        "VSUBSCRIBED" => "subscription",
        _ => "other",
    };
    let (description, color) = if kind == "addressbook" {
        (get("CR:addressbook-description"), get(ADDRESSBOOK_COLOR))
    } else {
        (get("C:calendar-description"), get("ICAL:calendar-color"))
    };
    let components = if kind == "calendar" {
        get("C:supported-calendar-component-set")
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let (mut items, mut bytes) = (0, 0);
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let item = entry.file_name().to_str().is_some_and(safe_component);
        // DirEntry::metadata does not follow a link.
        let meta = entry.metadata()?;
        if item && meta.is_file() {
            items += 1;
            bytes += meta.len();
        }
    }
    Ok(DavCollection {
        id: id.to_string(),
        kind: kind.to_string(),
        name: get("D:displayname"),
        description,
        color,
        components,
        items,
        bytes,
    })
}

/// A collection's settings. A folder without them (as Radicale makes a
/// mailbox's own folder) has none.
fn read_props(dir: &Path) -> Result<Map<String, Value>> {
    let path = dir.join(PROPS);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > MAX_PROPS_BYTES {
        return Err("unreadable collection settings".into());
    }
    let mut raw = Vec::new();
    fs::File::open(&path)?
        .take(MAX_PROPS_BYTES)
        .read_to_end(&mut raw)?;
    match serde_json::from_slice::<Value>(&raw)? {
        Value::Object(map) => Ok(map),
        _ => Err("unreadable collection settings".into()),
    }
}

fn props_json(props: &Map<String, Value>) -> Result<Vec<u8>> {
    // serde_json's Map keeps keys sorted, as Radicale writes them.
    Ok(serde_json::to_vec(props)?)
}

fn make_dir(path: &Path) -> Result<()> {
    #[allow(unused_mut)] // changed on Unix only
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o750);
    match b.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists && is_dir(path)? => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Writes a new file and flushes it to disk.
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Makes a folder's changed entries last (best effort: not every system
/// can open a folder for this).
fn sync_dir(path: &Path) {
    if let Ok(d) = fs::File::open(path) {
        let _ = d.sync_all();
    }
}

/// A name for a folder on its way out, unique while the lock is held.
fn leaving_name(what: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{TMP}{what}-{}-{nanos}", std::process::id())
}

/// Moves a folder to a name Radicale skips, then removes it: Radicale
/// never sees a half-removed folder.
fn remove_folder(parent: &Path, name: &str) -> Result<bool> {
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            // Not Radicale's; the link or file itself goes.
            fs::remove_file(&path)?;
            return Ok(true);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let away = parent.join(leaving_name("removed"));
    fs::rename(&path, &away)?;
    sync_dir(parent);
    fs::remove_dir_all(&away)?;
    Ok(true)
}

/// Makes a calendar or address book with the ID the panel chose. Making it
/// again with the same ID and kind changes nothing (a repeated request).
/// Returns whether it was made now.
pub fn create(
    storage: &Path,
    user: &str,
    id: &str,
    kind: DavKind,
    name: &str,
    description: &str,
    color: &str,
) -> Result<bool> {
    check_user(user)?;
    if !valid_new_id(id) {
        return refused("invalid calendar or address book ID");
    }
    let name = check_name(name)?;
    let description = check_description(description)?;
    let color = check_color(color)?;
    if !is_dir(storage)? {
        return Err("Radicale's storage folder is missing".into());
    }
    let root = storage.join(COLLECTION_ROOT);
    make_dir(&root)?;
    // As Radicale makes it at a mailbox's first login: a folder, no settings.
    let home = root.join(user);
    make_dir(&home)?;
    let target = home.join(id);
    if is_dir(&target)? {
        let tag = read_props(&target)?
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        return match (kind, tag.as_str()) {
            (DavKind::Calendar, "VCALENDAR") | (DavKind::Addressbook, "VADDRESSBOOK") => Ok(false),
            _ => refused("another calendar or address book has this ID"),
        };
    }
    let existing = fs::read_dir(&home)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(safe_component))
        .count();
    if existing >= MAX_COLLECTIONS {
        return refused("a mailbox can have at most 100 calendars and address books");
    }
    let mut props = Map::new();
    props.insert("D:displayname".into(), name.into());
    match kind {
        DavKind::Calendar => {
            props.insert("tag".into(), "VCALENDAR".into());
            // What Radicale's own page and most apps give a new calendar.
            props.insert(
                "C:supported-calendar-component-set".into(),
                "VEVENT,VJOURNAL,VTODO".into(),
            );
            if !description.is_empty() {
                props.insert("C:calendar-description".into(), description.into());
            }
            if !color.is_empty() {
                props.insert("ICAL:calendar-color".into(), color.into());
            }
        }
        DavKind::Addressbook => {
            props.insert("tag".into(), "VADDRESSBOOK".into());
            if !description.is_empty() {
                props.insert("CR:addressbook-description".into(), description.into());
            }
            if !color.is_empty() {
                props.insert(ADDRESSBOOK_COLOR.into(), color.into());
            }
        }
    }
    // Prepared under a name Radicale skips, then renamed into place.
    let tmp = home.join(format!("{TMP}new-{id}"));
    if fs::symlink_metadata(&tmp).is_ok() {
        remove_folder(&home, &format!("{TMP}new-{id}"))?;
    }
    make_dir(&tmp)?;
    write_new(&tmp.join(PROPS), &props_json(&props)?)?;
    sync_dir(&tmp);
    fs::rename(&tmp, &target)?;
    sync_dir(&home);
    Ok(true)
}

/// Renames a calendar or address book, or changes its description or
/// color. None leaves a setting as it is; an empty text removes it.
pub fn update(
    storage: &Path,
    user: &str,
    id: &str,
    name: Option<&str>,
    description: Option<&str>,
    color: Option<&str>,
) -> Result<()> {
    check_user(user)?;
    check_id(id)?;
    let dir = principal(storage, user).join(id);
    if !is_dir(&principal(storage, user))? || !is_dir(&dir)? {
        return refused("no such calendar or address book");
    }
    let Ok(mut props) = read_props(&dir) else {
        return refused("the settings of this calendar or address book cannot be read");
    };
    let tag = props.get("tag").and_then(Value::as_str).unwrap_or("");
    let (desc_key, color_key) = match tag {
        "VCALENDAR" => ("C:calendar-description", "ICAL:calendar-color"),
        "VADDRESSBOOK" => ("CR:addressbook-description", ADDRESSBOOK_COLOR),
        _ => return refused("only calendars and address books can be changed here"),
    };
    let mut set = |key: &str, value: String| {
        if value.is_empty() {
            props.remove(key);
        } else {
            props.insert(key.to_string(), value.into());
        }
    };
    if let Some(name) = name {
        set("D:displayname", check_name(name)?);
    }
    if let Some(text) = description {
        set(desc_key, check_description(text)?);
    }
    if let Some(color) = color {
        set(color_key, check_color(color)?);
    }
    let tmp = dir.join(format!("{TMP}props"));
    match fs::symlink_metadata(&tmp) {
        Ok(_) => fs::remove_file(&tmp)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    write_new(&tmp, &props_json(&props)?)?;
    fs::rename(&tmp, dir.join(PROPS))?;
    sync_dir(&dir);
    Ok(())
}

/// Removes a calendar or address book with everything in it. One that is
/// not there counts as removed.
pub fn delete(storage: &Path, user: &str, id: &str) -> Result<bool> {
    check_user(user)?;
    check_id(id)?;
    let home = principal(storage, user);
    if !is_dir(&home)? {
        return Ok(false);
    }
    remove_folder(&home, id)
}

/// Removes every calendar and address book of these mailboxes, with
/// Radicale's caches for them. Returns how many mailboxes had any.
pub fn purge(storage: &Path, users: &[String]) -> Result<usize> {
    for user in users {
        check_user(user)?;
    }
    if !is_dir(storage)? {
        return Ok(0);
    }
    let mut purged = 0;
    for parent in [COLLECTION_ROOT, COLLECTION_CACHE] {
        let parent = storage.join(parent);
        if !is_dir(&parent)? {
            continue;
        }
        for user in users {
            if remove_folder(&parent, user)? && parent.ends_with(COLLECTION_ROOT) {
                purged += 1;
            }
        }
    }
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID1: &str = "6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a";
    const ID2: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    fn storage() -> std::path::PathBuf {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("coco-dav-test-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn refusal(r: Result<impl std::fmt::Debug>) -> String {
        match r {
            Err(e) => match e.downcast_ref::<Refused>() {
                Some(r) => r.0.clone(),
                None => panic!("not a refusal: {e}"),
            },
            Ok(v) => panic!("accepted: {v:?}"),
        }
    }

    #[test]
    fn names() {
        for ok in ["info@example.com", "a.b+c_d-e@sub.example.co.uk", "x@y"] {
            assert!(valid_user(ok), "{ok}");
        }
        for bad in [
            "",
            "info",
            "Info@example.com",
            "a@b@c",
            "@example.com",
            "info@",
            ".info@example.com",
            "info@example.com~",
            "in/fo@example.com",
            "in\\fo@example.com",
            "in fo@example.com",
            "..",
            "info@exämple.com",
        ] {
            assert!(!valid_user(bad), "{bad:?}");
        }
        assert!(valid_new_id(ID1) && valid_new_id(ID2));
        for bad in [
            "",
            "6F1C0B2E-8D4A-4C3E-9B7F-2A5D1E0C9B8A",
            "6f1c0b2e8d4a4c3e9b7f2a5d1e0c9b8a",
            "6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8g",
            "../1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a",
        ] {
            assert!(!valid_new_id(bad), "{bad:?}");
        }
        for ok in ["calendar", "A0B1-C2D3", "Tâches", "my:calendar"] {
            assert!(safe_component(ok), "{ok}");
        }
        for bad in ["", ".", "..", ".Radicale.props", "a/b", "backup~", "a\nb"] {
            assert!(!safe_component(bad), "{bad:?}");
        }
        assert_eq!(check_color("#3A87AD").unwrap(), "#3a87adff");
        assert_eq!(check_color("#3a87ad80").unwrap(), "#3a87ad80");
        assert_eq!(check_color(" ").unwrap(), "");
        for bad in ["red", "#12345", "#1234567", "3a87ad", "#3a87ag"] {
            assert!(check_color(bad).is_err(), "{bad}");
        }
        assert!(check_name("  Work  ").unwrap() == "Work");
        assert!(
            check_name("").is_err()
                && check_name("a\nb").is_err()
                && check_name(&"x".repeat(101)).is_err()
        );
        assert!(
            check_description(&"x".repeat(1000)).is_ok() && check_description("two\nlines").is_ok()
        );
        assert!(
            check_description(&"x".repeat(1001)).is_err() && check_description("a\u{7}").is_err()
        );
    }

    #[test]
    fn owners() {
        let text = "info@a.test:{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA:40001:40001::/home/alice::userdb_mail_driver=maildir\n\
                    # a comment:x:1\n\
                    sales@a.test:{SHA512-CRYPT}$6$abc$def:40001:40001::/home/alice::\n\
                    INFO@A.TEST:x:40002:40002::/home/bob::\n\
                    broken line\n\
                    nouid@a.test:x:abc:1::/home::\n";
        let owners = passwd_owners(text);
        assert_eq!(owners.get("info@a.test"), Some(&40001));
        assert_eq!(owners.get("sales@a.test"), Some(&40001));
        assert_eq!(owners.len(), 2);

        assert_eq!(owned_by(&owners, 40001), ["info@a.test", "sales@a.test"]);
        assert!(owned_by(&owners, 40002).is_empty());
        assert_eq!(
            line_addresses(text),
            ["info@a.test", "sales@a.test", "info@a.test", "nouid@a.test"]
        );
        // A new address, and one another account has, start over; one this
        // account has already is kept as it is.
        let asked = ["info@a.test", "new@a.test"].map(String::from);
        assert_eq!(starting_over(&owners, 40001, &asked), ["new@a.test"]);
        assert_eq!(starting_over(&owners, 40002, &asked), asked);
    }

    #[test]
    fn collections() {
        let st = storage();
        let user = "info@example.com";
        assert!(list(&st, user).unwrap().is_empty());
        // A mailbox's first calendar makes its folder, as a login would.
        assert!(create(
            &st,
            user,
            ID1,
            DavKind::Calendar,
            " Work ",
            "Shifts",
            "#3A87AD"
        )
        .unwrap());
        assert!(create(&st, user, ID2, DavKind::Addressbook, "Clients", "", "").unwrap());
        let props: Value = serde_json::from_slice(
            &fs::read(st.join(COLLECTION_ROOT).join(user).join(ID1).join(PROPS)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            props,
            serde_json::json!({
                "C:calendar-description": "Shifts",
                "C:supported-calendar-component-set": "VEVENT,VJOURNAL,VTODO",
                "D:displayname": "Work",
                "ICAL:calendar-color": "#3a87adff",
                "tag": "VCALENDAR"
            })
        );
        // The same request again changes nothing; another kind is refused.
        assert!(!create(&st, user, ID1, DavKind::Calendar, "Work", "", "").unwrap());
        assert!(
            refusal(create(&st, user, ID1, DavKind::Addressbook, "Work", "", ""))
                .contains("has this ID")
        );

        // Items are the files without a dot; a client's own calendar and
        // Radicale's caches show as they are.
        let work = st.join(COLLECTION_ROOT).join(user).join(ID1);
        fs::write(
            work.join("event-1.ics"),
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        )
        .unwrap();
        fs::write(work.join("event-2.ics"), "x").unwrap();
        fs::create_dir(work.join(".Radicale.cache")).unwrap();
        fs::write(work.join(".Radicale.cache").join("event-1.ics"), "cache").unwrap();
        let phone = st.join(COLLECTION_ROOT).join(user).join("A1B2C3-PHONE");
        fs::create_dir(&phone).unwrap();
        fs::write(phone.join(PROPS), r#"{"tag":"VCALENDAR","D:displayname":"Phone","C:supported-calendar-component-set":"VEVENT"}"#).unwrap();
        fs::create_dir(st.join(COLLECTION_ROOT).join(user).join(".Radicale.tmp-x")).unwrap();
        let odd = st.join(COLLECTION_ROOT).join(user).join("odd");
        fs::create_dir(&odd).unwrap();
        fs::write(odd.join(PROPS), "not json").unwrap();
        let all = list(&st, user).unwrap();
        let ids: Vec<&str> = all.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["A1B2C3-PHONE", ID1, ID2, "odd"]);
        let w = &all[1];
        assert_eq!(
            (
                w.kind.as_str(),
                w.name.as_str(),
                w.description.as_str(),
                w.color.as_str()
            ),
            ("calendar", "Work", "Shifts", "#3a87adff")
        );
        assert_eq!((w.items, w.bytes), (2, 33));
        assert_eq!(w.components, ["VEVENT", "VJOURNAL", "VTODO"]);
        assert_eq!(
            (all[2].kind.as_str(), all[2].name.as_str()),
            ("addressbook", "Clients")
        );
        assert_eq!(all[3].kind, "other");

        // Renamed, recolored, description removed; other settings stay.
        update(&st, user, ID1, Some("Office"), Some(""), Some("#000000")).unwrap();
        let w = list(&st, user)
            .unwrap()
            .into_iter()
            .find(|c| c.id == ID1)
            .unwrap();
        assert_eq!(
            (
                w.name.as_str(),
                w.description.as_str(),
                w.color.as_str(),
                w.items
            ),
            ("Office", "", "#000000ff", 2)
        );
        update(&st, user, ID2, None, Some("Everyone"), Some("#ffffff")).unwrap();
        let a = list(&st, user)
            .unwrap()
            .into_iter()
            .find(|c| c.id == ID2)
            .unwrap();
        assert_eq!(
            (a.name.as_str(), a.description.as_str(), a.color.as_str()),
            ("Clients", "Everyone", "#ffffffff")
        );
        assert!(refusal(update(&st, user, "odd", Some("x"), None, None)).contains("cannot be read"));
        let sub = st.join(COLLECTION_ROOT).join(user).join("holidays");
        fs::create_dir(&sub).unwrap();
        fs::write(
            sub.join(PROPS),
            r#"{"tag":"VSUBSCRIBED","D:displayname":"Holidays"}"#,
        )
        .unwrap();
        assert!(
            refusal(update(&st, user, "holidays", Some("x"), None, None))
                .contains("only calendars")
        );
        let kinds: Vec<String> = list(&st, user)
            .unwrap()
            .into_iter()
            .map(|c| c.kind)
            .collect();
        assert_eq!(
            kinds,
            [
                "calendar",
                "calendar",
                "subscription",
                "addressbook",
                "other"
            ]
        );
        update(
            &st,
            user,
            "A1B2C3-PHONE",
            Some("Phone"),
            None,
            Some("#112233"),
        )
        .unwrap();
        assert!(refusal(update(&st, user, "missing", Some("x"), None, None)).contains("no such"));
        assert!(refusal(update(&st, user, "..", Some("x"), None, None)).contains("invalid"));
        assert!(refusal(update(&st, user, ID1, Some(""), None, None)).contains("1 to 100"));
        assert!(fs::read_dir(&work).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".Radicale.tmp")));

        // Deleting takes everything in it; a second time finds nothing.
        assert!(delete(&st, user, ID1).unwrap());
        assert!(!delete(&st, user, ID1).unwrap());
        assert!(!work.exists());
        assert!(refusal(delete(&st, user, "../other@example.com")).contains("invalid"));
        let left: Vec<String> = fs::read_dir(st.join(COLLECTION_ROOT).join(user))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !left.iter().any(|n| n.starts_with(".Radicale.tmp-removed")),
            "{left:?}"
        );

        // Bad input never reaches the disk.
        for (r, want) in [
            (
                create(&st, "Info@example.com", ID1, DavKind::Calendar, "x", "", ""),
                "address",
            ),
            (
                create(&st, user, "not-a-uuid", DavKind::Calendar, "x", "", ""),
                "ID",
            ),
            (
                create(&st, user, ID1, DavKind::Calendar, "", "", ""),
                "1 to 100",
            ),
            (
                create(&st, user, ID1, DavKind::Calendar, "x", "", "blue"),
                "color",
            ),
        ] {
            assert!(refusal(r).contains(want), "{want}");
        }
        let homes: Vec<String> = fs::read_dir(st.join(COLLECTION_ROOT))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(homes, [user]);
        fs::remove_dir_all(&st).unwrap();
    }

    #[test]
    fn limits_and_purge() {
        let st = storage();
        let user = "sales@example.com";
        let other = "info@example.com";
        for i in 0..MAX_COLLECTIONS {
            let id = format!("00000000-0000-4000-8000-{i:012x}");
            create(&st, user, &id, DavKind::Calendar, "c", "", "").unwrap();
        }
        let r = create(&st, user, ID1, DavKind::Calendar, "one more", "", "");
        assert!(refusal(r).contains("at most 100"));
        create(&st, other, ID1, DavKind::Addressbook, "Kept", "", "").unwrap();
        fs::create_dir_all(st.join(COLLECTION_CACHE).join(user)).unwrap();
        let users = vec![user.to_string(), "nobody@example.com".to_string()];
        assert_eq!(purge(&st, &users).unwrap(), 1);
        assert!(!st.join(COLLECTION_ROOT).join(user).exists());
        assert!(!st.join(COLLECTION_CACHE).join(user).exists());
        assert_eq!(list(&st, other).unwrap().len(), 1);
        assert_eq!(purge(&st, &users).unwrap(), 0);
        assert!(purge(&st, &["../etc".to_string()]).is_err());
        // Without Radicale's folder there is nothing to do.
        assert_eq!(purge(&st.join("missing"), &users).unwrap(), 0);
        assert!(create(
            &st.join("missing"),
            user,
            ID1,
            DavKind::Calendar,
            "c",
            "",
            ""
        )
        .is_err());
        fs::remove_dir_all(&st).unwrap();
    }

    #[test]
    fn requests() {
        let req: StoreRequest = serde_json::from_str(
            r#"{"storage":"/var/lib/radicale/collections","op":{"op":"create","user":"info@example.com","id":"6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a","kind":"calendar","name":"Work"}}"#,
        )
        .unwrap();
        assert!(req.op.writes());
        assert!(matches!(
            req.op,
            StoreOp::Create {
                kind: DavKind::Calendar,
                ..
            }
        ));
        assert!(serde_json::from_str::<StoreRequest>(
            r#"{"storage":"/x","op":{"op":"list","user":"a@b","extra":1}}"#
        )
        .is_err());
        assert!(!StoreOp::List { user: "a@b".into() }.writes());
        let st = storage();
        let out = run(
            &st,
            &StoreOp::List {
                user: "a@b.test".into(),
            },
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({"collections": []}));
        fs::remove_dir_all(&st).unwrap();

        // What the panel asks for, checked before the helper runs.
        let user = "info@example.com";
        assert_eq!(
            store_op(user, DavAction::List, None, None, None, None, None).unwrap(),
            StoreOp::List { user: user.into() }
        );
        assert_eq!(
            store_op(
                user,
                DavAction::Create,
                Some(DavKind::Addressbook),
                Some(ID1),
                Some(" Team "),
                None,
                Some("#FFFFFF")
            )
            .unwrap(),
            StoreOp::Create {
                user: user.into(),
                id: ID1.into(),
                kind: DavKind::Addressbook,
                name: "Team".into(),
                description: String::new(),
                color: "#ffffffff".into(),
            }
        );
        assert_eq!(
            store_op(
                user,
                DavAction::Update,
                None,
                Some("A1B2-PHONE"),
                None,
                Some(""),
                None
            )
            .unwrap(),
            StoreOp::Update {
                user: user.into(),
                id: "A1B2-PHONE".into(),
                name: None,
                description: Some(String::new()),
                color: None,
            }
        );
        assert_eq!(
            store_op(
                user,
                DavAction::Delete,
                None,
                Some("A1B2-PHONE"),
                None,
                None,
                None
            )
            .unwrap(),
            StoreOp::Delete {
                user: user.into(),
                id: "A1B2-PHONE".into()
            }
        );
        for (r, want) in [
            (
                store_op(
                    "Info@example.com",
                    DavAction::List,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                "address",
            ),
            (
                store_op(
                    user,
                    DavAction::Create,
                    None,
                    Some(ID1),
                    Some("x"),
                    None,
                    None,
                ),
                "calendar or an address book",
            ),
            (
                store_op(
                    user,
                    DavAction::Create,
                    Some(DavKind::Calendar),
                    Some("A1B2-PHONE"),
                    Some("x"),
                    None,
                    None,
                ),
                "ID",
            ),
            (
                store_op(
                    user,
                    DavAction::Create,
                    Some(DavKind::Calendar),
                    Some(ID1),
                    None,
                    None,
                    None,
                ),
                "1 to 100",
            ),
            (
                store_op(user, DavAction::Update, None, Some(ID1), None, None, None),
                "nothing to change",
            ),
            (
                store_op(
                    user,
                    DavAction::Update,
                    None,
                    Some(ID1),
                    None,
                    None,
                    Some("red"),
                ),
                "color",
            ),
            (
                store_op(user, DavAction::Delete, None, None, None, None, None),
                "invalid",
            ),
            (
                store_op(
                    user,
                    DavAction::Delete,
                    None,
                    Some(".Radicale.props"),
                    None,
                    None,
                    None,
                ),
                "invalid",
            ),
        ] {
            assert!(refusal(r).contains(want), "{want}");
        }

        // A refusal is told; another error is only logged.
        let r = StoreReply::from_result(refused("no such calendar or address book"));
        assert!(!r.ok && r.refused && r.error == "no such calendar or address book");
        let r = StoreReply::from_result(Err("disk full".into()));
        assert!(!r.ok && !r.refused);
        let r = StoreReply::from_result(Ok(serde_json::json!({"id": ID1})));
        let back: StoreReply = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        assert!(back.ok && back.result["id"] == ID1);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        use std::os::unix::fs::symlink;
        let st = storage();
        let outside = storage();
        let user = "info@example.com";
        fs::create_dir_all(st.join(COLLECTION_ROOT)).unwrap();
        // A mailbox folder that is a link is not listed through, nor
        // written through; purging removes the link and nothing behind it.
        fs::write(outside.join("keep"), "x").unwrap();
        symlink(&outside, st.join(COLLECTION_ROOT).join(user)).unwrap();
        assert!(list(&st, user).is_err());
        assert!(create(&st, user, ID1, DavKind::Calendar, "c", "", "").is_err());
        assert_eq!(purge(&st, &[user.to_string()]).unwrap(), 1);
        assert!(outside.join("keep").exists());
        // A collection that is a link is skipped; a linked item is no item.
        create(&st, user, ID1, DavKind::Calendar, "c", "", "").unwrap();
        let home = st.join(COLLECTION_ROOT).join(user);
        symlink(&outside, home.join("linked")).unwrap();
        symlink(outside.join("keep"), home.join(ID1).join("item.ics")).unwrap();
        let all = list(&st, user).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].items, 0);
        assert!(delete(&st, user, "linked").unwrap());
        assert!(outside.join("keep").exists());
        fs::remove_dir_all(&st).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }
}
