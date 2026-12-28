//! Who somebody is in an image.

/// How much of `/etc/passwd` or of `/etc/group` is looked at. The image could have any size there,
/// and it would all be in memory.
pub const MOST: u64 = 8 << 20;

/// A user and a group.
pub type Pair = (u32, u32);

/// What `/etc/passwd` and `/etc/group` say about someone.
pub struct Account {
    /// Who it is.
    pub user: Pair,
    /// Its other groups.
    pub groups: Vec<u32>,
    /// Its directory.
    pub home: String,
}

/// Finds out who `who` is with the texts of `/etc/passwd` and `/etc/group`.
pub fn account(users: &str, groups: &str, who: &str) -> Result<Account, String> {
    let lines = |text: &str| -> Vec<Vec<String>> {
        let split = |l: &str| l.split(':').map(str::to_owned).collect::<Vec<_>>();
        text.lines().map(split).filter(|l| l.len() > 3).collect()
    };
    let (users, groups) = (lines(users), lines(groups));
    let find = |all: &[Vec<String>], name: &str| {
        let by_name = all.iter().find(|l| l[0] == name);
        by_name
            .or_else(|| all.iter().find(|l| l[2] == name))
            .cloned()
    };
    let (user, group) = match who.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (who, None),
    };
    let user = if user.is_empty() { "0" } else { user };
    let line = find(&users, user);
    let number = |line: &Option<Vec<String>>, name: &str, kind: &str| {
        let known = line.as_ref().map_or(name, |l| &l[2]);
        known
            .parse::<u32>()
            .map_err(|_| format!("the image has no {kind} called {name}"))
    };
    let main = line.as_ref().and_then(|l| l[3].parse().ok()).unwrap_or(0);
    let name = line.as_ref().map_or(user, |l| &l[0]);
    let is_member = |l: &&Vec<String>| l[3].split(',').any(|m| m == name);
    Ok(Account {
        user: (
            number(&line, user, "user")?,
            match group {
                Some(group) => number(&find(&groups, group), group, "group")?,
                None => main,
            },
        ),
        groups: match group {
            Some(_) => Vec::new(),
            None => {
                let mine = groups.iter().filter(is_member);
                mine.filter_map(|l| l[2].parse().ok()).collect()
            }
        },
        home: line
            .and_then(|l| l.get(5).cloned())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "/".into()),
    })
}
