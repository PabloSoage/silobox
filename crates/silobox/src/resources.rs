//! The commands about volumes and networks.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::arguments::{Options, UsageError};
use crate::container::new_id;
use crate::home::Home;
use crate::lan::{self, Card, Said};
use crate::manage::print_line;
use crate::networks::{Definition, shown};
use crate::template::Template;
use crate::{Failure, describe, each, volumes};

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
    let values = ["-d", "--driver", "-o", "--opt", "--label", "--filter"];
    let options = Options::parse(rest, &flags, &values)?;
    let driver = options.value("-d").or(options.value("--driver"));
    if let Some(driver) = driver.filter(|d| *d != "local") {
        return Err(UsageError(format!("--driver {driver}: there is only `local`")).into());
    }
    let mut wanted = volumes::Definition::default();
    if options.has_value(&["-o", "--opt"]) {
        let all = options.all("-o").iter().chain(options.all("--opt"));
        let pairs = all.map(|text| match text.split_once('=') {
            Some((name, value)) => Ok((name.to_owned(), value.to_owned())),
            None => Err(UsageError(format!("not NAME=VALUE: {text}"))),
        });
        wanted = volumes::Definition::with_options(&pairs.collect::<Result<_, _>>()?)?;
    }
    for text in options.all("--label") {
        let (name, value) = text.split_once('=').unwrap_or((text, ""));
        wanted.labels.insert(name.into(), value.into());
    }
    let homes = Home::all()?;
    let owner = |name: &str| {
        let has = |home: &&Home| home.existing_volume(name).is_ok();
        homes.iter().find(has).unwrap_or(&homes[0])
    };
    match options.names(1..=usize::MAX)? {
        [list] if list == "ls" || list == "list" => {
            for home in &homes {
                for name in home.volumes()? {
                    if is_wanted(home, &name, options.all("--filter"))? {
                        print_line(&name);
                    }
                }
            }
        }
        [create] if create == "create" => {
            let name = new_id();
            homes[0].define_volume(&name, &wanted)?;
            print_line(&name);
        }
        [create, name] if create == "create" => {
            homes[0].define_volume(name, &wanted)?;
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

/// Whether a volume is as all the filters say: `name=PART` or `label=NAME[=VALUE]`.
fn is_wanted(home: &Home, name: &str, filters: &[String]) -> Result<bool, Failure> {
    for filter in filters {
        let is_so = match filter.split_once('=') {
            Some(("name", part)) => name.contains(part),
            Some(("label", text)) => {
                let labels = home.volume_settings(name)?.labels;
                match text.split_once('=') {
                    Some((label, value)) => labels.get(label).is_some_and(|v| v == value),
                    None => labels.contains_key(text),
                }
            }
            _ => {
                let why = format!("volumes have no filter {filter}: only name= and label=");
                return Err(UsageError(why).into());
            }
        };
        if !is_so {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Does what follows `network`.
pub fn network(rest: &[String]) -> Result<(), Failure> {
    let homes = Home::all()?;
    if let Some((what, names)) = rest.split_first()
        && what == "inspect"
    {
        return inspect(names, |name| describe::network(&homes, name));
    }
    let flags = ["-q", "--quiet", "-f", "--force", "--internal"];
    let values = [
        "-d",
        "--driver",
        "--alias",
        "--network-alias",
        "-o",
        "--opt",
    ];
    let ranges = ["--subnet", "--gateway", "--ip-range"];
    let options = Options::parse(rest, &flags, &[&values[..], &ranges].concat())?;
    let driver = options.value("-d").or(options.value("--driver"));
    let mut card = None;
    if let Some(driver) = driver.filter(|d| matches!(*d, "macvlan" | "ipvlan")) {
        let mut said = Said {
            driver,
            subnet: options.value("--subnet"),
            gateway: options.value("--gateway"),
            range: options.value("--ip-range"),
            ..Said::default()
        };
        for option in options.all("-o").iter().chain(options.all("--opt")) {
            let (name, value) = option.split_once('=').unwrap_or((option, ""));
            said.options.insert(name.into(), value.into());
        }
        if options.has("--internal") {
            let why = "the network of a card is as open as the card is";
            return Err(UsageError(format!("--internal: {why}")).into());
        }
        card = Some(Card::read(&said)?);
        if let Some(why) = lan::refusal() {
            return Err(why.into());
        }
    } else if let Some(range) = ranges.iter().find(|r| options.value(r).is_some()) {
        let why = "the addresses of all the networks are of 172.30.0.0/24, and what separates them is not \
            the address: run --ip chooses one";
        return Err(UsageError(format!("{range}: {why}")).into());
    }
    if let Some(driver) = driver.filter(|d| card.is_none() && !matches!(*d, "nat" | "bridge")) {
        let why = format!("--driver {driver}: only bridge, macvlan and ipvlan are known");
        return Err(UsageError(why).into());
    }
    let force = options.has("-f") || options.has("--force");
    let mut all = BTreeSet::new();
    for home in &homes {
        all.extend(home.networks()?);
        for record in home.records()? {
            all.extend(
                record
                    .settings
                    .networks()
                    .into_iter()
                    .map(|n| shown(n).to_owned()),
            );
        }
    }
    let container = |name: &str| {
        let mut why = None;
        for home in &homes {
            match home.find(name) {
                Ok(record) => return Ok((home, record)),
                Err(e) => why = Some(e),
            }
        }
        Err(why.unwrap_or_else(|| "there are no containers".into()))
    };
    match options.names(1..=usize::MAX)? {
        [list] if list == "ls" || list == "list" => {
            all.remove("nat");
            for name in ["nat", "none"].map(String::from).iter().chain(&all) {
                print_line(name);
            }
        }
        [create, name] if create == "create" => {
            if all.contains(name) {
                return Err(format!("there is already a network called {name}").into());
            }
            let internal = options.has("--internal");
            let wanted = Definition { internal, card };
            for home in &homes {
                home.define_network(name, &wanted)?;
            }
            print_line(name);
        }
        [connect, network, name] if connect == "connect" => {
            let (home, record) = container(name)?;
            let alias = options
                .value("--alias")
                .or(options.value("--network-alias"));
            let alias = alias.map(crate::arguments::parse_host).transpose()?;
            home.connect(&record, network, alias.as_slice())?;
        }
        [disconnect, network, name] if disconnect == "disconnect" => {
            let (home, record) = container(name)?;
            home.disconnect(&record, network)?;
        }
        [prune] if prune == "prune" => {
            let mut gone = BTreeSet::new();
            for home in &homes {
                for name in home.networks()? {
                    // It fails for those that are used.
                    if home.remove_network(&name).is_ok() {
                        gone.insert(name);
                    }
                }
            }
            gone.iter().for_each(|name| print_line(name));
        }
        [remove, names @ ..] if (remove == "rm" || remove == "remove") && !names.is_empty() => {
            each(names, |name| {
                let mut was_there = false;
                for home in &homes {
                    was_there |= home.remove_network(name)?;
                }
                match was_there || force {
                    true => Ok(()),
                    false => Err(format!("no such network: {name}").into()),
                }
            })?;
        }
        _ => {
            let why = "network needs ls, prune, create, rm or inspect and names, \
                       or connect or disconnect with a network and a container";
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
