// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Named bundles of per-app policy and HTTPS exclusions for a device
//! family, applied and reverted as one choice.
//!
//! A preset only writes through the existing `app-policy` and
//! `https-exclusions` files, merging with what the user already chose.
//! Applying twice changes nothing the second time. Reverting removes
//! exactly the preset's own entries: an `https=off` the user set by hand
//! for a preset package, or a preset host the user excluded by hand,
//! is removed too, because the files do not record who wrote an entry.
//! Other user entries, including a `cosmetic=off` on a preset package,
//! are kept.

use std::collections::BTreeSet;

use anyhow::Result;

use crate::app_policy::{AppPolicies, AppPolicy};
use crate::exclusions::UserExclusions;
use crate::paths::Paths;

/// One named bundle. `ad_packages` are named for the user to choose;
/// they are system apps, so a preset never selects them itself:
/// selection eligibility is the host program's to judge.
pub struct Preset {
    pub name: &'static str,
    /// Packages whose HTTPS is never decrypted.
    pub https_off_packages: &'static [&'static str],
    /// Hosts (and their subdomains) never decrypted, for any app.
    pub https_excluded_hosts: &'static [&'static str],
    /// Packages known to carry the vendor's own advertising.
    pub ad_packages: &'static [&'static str],
}

/// Xiaomi HyperOS system services that break when decrypted or
/// filtered: Mi Push, the Xiaomi account and cloud, system updates,
/// themes, and the security and power managers. The vendor's ad
/// packages are listed separately and left for the user to select.
pub const HYPEROS: Preset = Preset {
    name: "hyperos",
    https_off_packages: &[
        "com.android.thememanager",
        "com.android.updater",
        "com.miui.cloudbackup",
        "com.miui.cloudservice",
        "com.miui.micloudsync",
        "com.miui.powerkeeper",
        "com.miui.securitycenter",
        "com.xiaomi.account",
        "com.xiaomi.discover",
        "com.xiaomi.joyose",
        "com.xiaomi.xmsf",
    ],
    https_excluded_hosts: &["mi.com", "miui.com", "xiaomi.com", "xiaomi.net"],
    ad_packages: &["com.miui.analytics", "com.miui.msa.global"],
};

pub fn by_name(name: &str) -> Option<&'static Preset> {
    match name {
        "hyperos" => Some(&HYPEROS),
        _ => None,
    }
}

/// What an apply or revert changed, for the command to report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changed {
    pub packages: usize,
    pub hosts: usize,
}

impl Preset {
    pub fn apply(&self, paths: &Paths) -> Result<Changed> {
        let mut changed = Changed::default();

        let mut entries = AppPolicies::try_load(&paths.app_policy())?
            .entries()
            .clone();
        for package in self.https_off_packages {
            let entry = entries.entry((*package).to_owned()).or_default();
            if entry.https {
                entry.https = false;
                changed.packages += 1;
            }
        }
        AppPolicies::replace(&paths.app_policy(), entries)?;

        let mut hosts: BTreeSet<String> = UserExclusions::try_load(&paths.https_exclusions())?
            .list()
            .into_iter()
            .collect();
        for host in self.https_excluded_hosts {
            // An exclusion wins over a force-include of the same host,
            // as in `UserExclusions::edit`.
            if hosts.remove(&format!("!{host}")) || !hosts.contains(*host) {
                changed.hosts += 1;
            }
            hosts.insert((*host).to_owned());
        }
        let hosts: Vec<String> = hosts.into_iter().collect();
        UserExclusions::replace(&paths.https_exclusions(), &hosts)?;

        Ok(changed)
    }

    pub fn revert(&self, paths: &Paths) -> Result<Changed> {
        let mut changed = Changed::default();

        let mut entries = AppPolicies::try_load(&paths.app_policy())?
            .entries()
            .clone();
        for package in self.https_off_packages {
            if let Some(entry) = entries.get_mut(*package)
                && !entry.https
            {
                entry.https = true;
                changed.packages += 1;
                if *entry == AppPolicy::default() {
                    entries.remove(*package);
                }
            }
        }
        AppPolicies::replace(&paths.app_policy(), entries)?;

        let mut hosts: BTreeSet<String> = UserExclusions::try_load(&paths.https_exclusions())?
            .list()
            .into_iter()
            .collect();
        for host in self.https_excluded_hosts {
            if hosts.remove(*host) {
                changed.hosts += 1;
            }
        }
        let hosts: Vec<String> = hosts.into_iter().collect();
        UserExclusions::replace(&paths.https_exclusions(), &hosts)?;

        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyperos_apply_is_idempotent_and_revert_keeps_user_entries() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());

        // The user's own choices, made before the preset.
        AppPolicies::set(
            &paths.app_policy(),
            "com.example.bank",
            crate::app_policy::Key::Https,
            false,
        )
        .unwrap();
        AppPolicies::set(
            &paths.app_policy(),
            "com.xiaomi.xmsf",
            crate::app_policy::Key::Cosmetic,
            false,
        )
        .unwrap();
        UserExclusions::edit(&paths.https_exclusions(), "bank.example", true).unwrap();
        UserExclusions::edit(&paths.https_exclusions(), "!mi.com", true).unwrap();

        let first = HYPEROS.apply(&paths).unwrap();
        assert_eq!(first.packages, HYPEROS.https_off_packages.len());
        assert_eq!(first.hosts, HYPEROS.https_excluded_hosts.len());

        let policies = AppPolicies::load(&paths.app_policy());
        for package in HYPEROS.https_off_packages {
            assert!(!policies.https_enabled(package), "{package}");
        }
        assert!(!policies.cosmetic_enabled("com.xiaomi.xmsf"));
        let hosts = UserExclusions::load(&paths.https_exclusions()).list();
        for host in HYPEROS.https_excluded_hosts {
            assert!(hosts.iter().any(|entry| entry == host), "{host}");
        }
        assert!(!hosts.iter().any(|entry| entry == "!mi.com"));

        let second = HYPEROS.apply(&paths).unwrap();
        assert_eq!(second, Changed::default());

        let reverted = HYPEROS.revert(&paths).unwrap();
        assert_eq!(reverted.packages, HYPEROS.https_off_packages.len());
        assert_eq!(reverted.hosts, HYPEROS.https_excluded_hosts.len());

        let policies = AppPolicies::load(&paths.app_policy());
        for package in HYPEROS.https_off_packages {
            assert!(policies.https_enabled(package), "{package}");
        }
        // The user's own entries survive the revert.
        assert!(!policies.https_enabled("com.example.bank"));
        assert!(!policies.cosmetic_enabled("com.xiaomi.xmsf"));
        assert_eq!(
            UserExclusions::load(&paths.https_exclusions()).list(),
            vec!["bank.example"]
        );

        let again = HYPEROS.revert(&paths).unwrap();
        assert_eq!(again, Changed::default());
    }

    #[test]
    fn only_known_presets_are_named() {
        assert!(by_name("hyperos").is_some());
        assert!(by_name("pixel").is_none());
        assert!(by_name("").is_none());
    }
}
