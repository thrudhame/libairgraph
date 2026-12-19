//! App recipes stay outside the C API and kernel.
use airgraph_core::clock::FamilyClock;
use airgraph_wire::v0::{MAX_EPOCH_HOURS, MIN_EPOCH_HOURS, NETWORK_EPOCH_HOURS};
use serde::Deserialize;

pub const PROFILE_NAMES: [&str; 2] = ["relaxed", "paranoid"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    name: String,
    version: u32,
    pub ask_while_discovering: bool,
    pub withhold: bool,
    pub k_min: u16,
    pub initial_read_depth: u16,
    epoch_hours: u64,
    tenant_ttl_hours: u64,
    pub prekey_window_epochs: u64,
    pub prekey_settle_epochs: u64,
}

pub fn load_recipe(name: &str) -> Result<Recipe, String> {
    let text = match name {
        "relaxed" => include_str!("../../../profiles/relaxed.toml"),
        "paranoid" => include_str!("../../../profiles/paranoid.toml"),
        _ => return Err(format!("unknown profile {name}")),
    };
    parse_recipe(name, text)
}

fn parse_recipe(name: &str, text: &str) -> Result<Recipe, String> {
    let recipe: Recipe =
        toml::from_str(text).map_err(|error| format!("profile {name}: {error}"))?;
    if recipe.name != name
        || recipe.version != 0
        || recipe.k_min > recipe.initial_read_depth
        || FamilyClock::new(recipe.epoch_hours, MIN_EPOCH_HOURS, MAX_EPOCH_HOURS).is_none()
        || recipe.tenant_ttl_hours < 2 * NETWORK_EPOCH_HOURS
    {
        return Err(format!(
            "profile {name} does not match the clock and depth contract"
        ));
    }
    for (field, count) in [
        ("prekey_window_epochs", recipe.prekey_window_epochs),
        ("prekey_settle_epochs", recipe.prekey_settle_epochs),
    ] {
        if count == 0 {
            return Err(format!("profile {name}: {field} must be nonzero"));
        }
    }
    recipe
        .prekey_window_epochs
        .checked_add(recipe.prekey_settle_epochs)
        .and_then(|epochs| epochs.checked_mul(recipe.epoch_hours))
        .ok_or_else(|| {
            format!(
                "profile {name}: prekey_window_epochs + prekey_settle_epochs overflows in hours"
            )
        })?;
    Ok(recipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_prekey_windows_are_working_values_inside_the_tenant_ttl() {
        for name in PROFILE_NAMES {
            let recipe = load_recipe(name).unwrap();
            assert_eq!(recipe.prekey_window_epochs, 16);
            assert_eq!(recipe.prekey_settle_epochs, 4);
            let hours =
                (recipe.prekey_window_epochs + recipe.prekey_settle_epochs) * recipe.epoch_hours;
            assert_eq!(hours, 40);
            assert!(hours < recipe.tenant_ttl_hours);
        }
    }

    #[test]
    fn invalid_chat_prekey_counts_report_the_profile_and_field() {
        let text = include_str!("../../../profiles/relaxed.toml");
        for (value, replacement, field) in [
            ("prekey_window_epochs = 16", "", "prekey_window_epochs"),
            ("prekey_settle_epochs = 4", "", "prekey_settle_epochs"),
            (
                "prekey_window_epochs = 16",
                "prekey_window_epochs = 0",
                "prekey_window_epochs",
            ),
            (
                "prekey_settle_epochs = 4",
                "prekey_settle_epochs = -1",
                "prekey_settle_epochs",
            ),
            (
                "prekey_window_epochs = 16",
                "prekey_window_epochs = 9223372036854775807",
                "prekey_window_epochs",
            ),
        ] {
            let error = parse_recipe("relaxed", &text.replace(value, replacement)).unwrap_err();
            assert!(
                error.contains("relaxed") && error.contains(field),
                "{error}"
            );
        }
    }

    #[test]
    fn recipes_have_distinct_request_flags() {
        let relaxed = load_recipe("relaxed").unwrap();
        let paranoid = load_recipe("paranoid").unwrap();
        assert!(relaxed.ask_while_discovering);
        assert!(!paranoid.ask_while_discovering);
        assert!(!relaxed.withhold && !paranoid.withhold);
        assert!(load_recipe("other").is_err());
    }

    #[test]
    fn ea3_recipes_validate_the_epoch_ladder_and_ttl_floor() {
        let recipe = |hours, ttl| {
            format!(
                "name = \"relaxed\"\nversion = 0\nask_while_discovering = true\nwithhold = false\n\
             k_min = 4\ninitial_read_depth = 4\nepoch_hours = {hours}\ntenant_ttl_hours = {ttl}\n\
             prekey_window_epochs = 16\nprekey_settle_epochs = 4\n"
            )
        };
        for hours in (1..=13).map(|power| 1_u64 << power) {
            assert!(parse_recipe("relaxed", &recipe(hours, 128)).is_ok());
        }
        for hours in [0, 1, 3, 6, 16384] {
            assert!(parse_recipe("relaxed", &recipe(hours, 128)).is_err());
        }
        for ttl in [128, 129, 256] {
            assert!(parse_recipe("relaxed", &recipe(4, ttl)).is_ok());
        }
        for ttl in [0, 64, 127] {
            assert!(parse_recipe("relaxed", &recipe(4, ttl)).is_err());
        }
    }
}
