//! App recipes stay outside the C API and kernel.
use serde::Deserialize;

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
}

pub fn load_recipe(name: &str) -> Result<Recipe, String> {
    let text = match name {
        "relaxed" => include_str!("../../../profiles/relaxed.toml"),
        "paranoid" => include_str!("../../../profiles/paranoid.toml"),
        _ => return Err(format!("unknown profile {name}")),
    };
    let recipe: Recipe =
        toml::from_str(text).map_err(|error| format!("profile {name}: {error}"))?;
    if recipe.name != name
        || recipe.version != 0
        || recipe.k_min > recipe.initial_read_depth
        || recipe.epoch_hours != 2
        || recipe.tenant_ttl_hours != 128
    {
        return Err(format!(
            "profile {name} does not match the M1 clock and depth contract"
        ));
    }
    Ok(recipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipes_have_distinct_request_flags() {
        let relaxed = load_recipe("relaxed").unwrap();
        let paranoid = load_recipe("paranoid").unwrap();
        assert!(relaxed.ask_while_discovering);
        assert!(!paranoid.ask_while_discovering);
        assert!(!relaxed.withhold && !paranoid.withhold);
        assert!(load_recipe("other").is_err());
    }
}
