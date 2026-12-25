//! The commands about volumes and networks.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::arguments::{Options, UsageError};
use crate::container::{NETWORK, new_id};
use crate::home::{self, Home};
use crate::manage::print_line;
use crate::template::Template;
use crate::{Failure, describe, each};

/// Does what follows `volume`.
pub fn volume(rest: &[String]) -> Result<(), Failure> {
    if let Some((what, names)) = rest.split_first()
        && what == "inspect"
    {
        let homes = Home::all()?;
        return inspect(names, |name| {
            let has = |home: &&Home| home.existing_volume(name).is_ok();
            describe::volume(homes.iter().find(has).unwrap_or(&homes[0]), name)
        });
    }
    let flags = ["-q", "--quiet", "-f", "--force", "-a", "--all"];
    let options = Options::parse(rest, &flags, &[])?;
    let homes = Home::all()?;
    let owner = |name: &str| {
        let has = |home: &&Home| home.existing_volume(name).is_ok();
        homes.iter().find(has).unwrap_or(&homes[0])
    };
    match options.names(1..=usize::MAX)? {
        [list] if list == "ls" || list == "list" => {
            for home in &homes {
                for name in home.volumes()? {
                    print_line(&name);
                }
            }
        }
        [create] if create == "create" => {
            let name = new_id();
            homes[0].volume(&name)?;
            print_line(&name);
        }
        [create, name] if create == "create" => {
            homes[0].volume(name)?;
            print_line(name);
        }
        [remove, names @ ..] if (remove == "rm" || remove == "remove") && !names.is_empty() => {
            each(names, |name| owner(name).remove_volume(name))?;
        }
        [prune] if prune == "prune" => {
            for home in &homes {
                let all = options.has("-a") || options.has("--all");
                home.prune_volumes(all)?.iter().for_each(|n| print_line(n));
            }
        }
        _ => {
            let why = "volume needs ls, create, prune, or rm or inspect and names";
            return Err(UsageError(why.into()).into());
        }
    }
    Ok(())
}

/// Does what follows `network`.
pub fn network(rest: &[String]) -> Result<(), Failure> {
    let homes = Home::all()?;
    if let Some((what, names)) = rest.split_first()
        && what == "inspect"
    {
        return inspect(names, |name| describe::network(&homes, name));
    }
    let flags = ["-q", "--quiet", "-f", "--force"];
    let options = Options::parse(rest, &flags, &["-d", "--driver"])?;
    let mut used = BTreeSet::new();
    for home in &homes {
        for record in home.records()? {
            let group = record.settings.group.unwrap_or_default();
            used.extend(group.strip_prefix(NETWORK).map(String::from));
        }
    }
    match options.names(1..=usize::MAX)? {
        [list] if list == "ls" || list == "list" => {
            for name in ["nat", "none"].map(String::from).iter().chain(&used) {
                print_line(name);
            }
        }
        // There is nothing to make: it is there while a container has its name.
        [create, name] if create == "create" && home::is_name(name) => print_line(name),
        [prune] if prune == "prune" => {}
        [remove, names @ ..] if (remove == "rm" || remove == "remove") && !names.is_empty() => {
            each(names, |name| match used.contains(name) {
                true => Err(format!("{name} is of some container").into()),
                false => Ok(()),
            })?;
        }
        _ => {
            let why = "network needs ls, prune, or create, rm or inspect and names";
            return Err(UsageError(why.into()).into());
        }
    }
    Ok(())
}

/// Everything about the volume or the network with this name, if there is one.
pub fn volume_or_network(name: &str) -> Result<Option<Value>, Failure> {
    let homes = Home::all()?;
    for home in &homes {
        if home.existing_volume(name).is_ok() {
            return describe::volume(home, name).map(Some);
        }
    }
    Ok(describe::network(&homes, name).ok())
}

/// Does what follows an `inspect`: prints what `describe` says of each name, as a list or as the
/// format asks.
pub fn inspect(
    rest: &[String],
    describe: impl Fn(&str) -> Result<Value, Failure>,
) -> Result<(), Failure> {
    let options = Options::parse(rest, &[], &["-f", "--format"])?;
    let format = options.value("-f").or(options.value("--format"));
    let template = format.filter(|&f| f != "json").map(Template::parse);
    let template = template.transpose()?;
    let mut all = Vec::new();
    for name in options.names(1..=usize::MAX)? {
        let value = describe(name)?;
        match &template {
            Some(template) => print_line(&template.write(&value)?),
            None => all.push(value),
        }
    }
    if format.is_some() && template.is_none() {
        print_line(&serde_json::to_string(&all)?);
    } else if template.is_none() {
        print_line(&serde_json::to_string_pretty(&all)?);
    }
    Ok(())
}
