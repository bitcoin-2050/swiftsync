// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the repository promises beyond its code: every source file names its author and its
//! license, and the fuzz targets and the comparison, Cargo workspaces of their own, follow the same
//! rules as the crate.

use std::fs;
use std::path::{Path, PathBuf};

/// The first two lines of every source file.
const SOURCE_HEADER: &str = "\
// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later
";

/// Where the sources are; what a build writes is elsewhere.
const SOURCE_DIRECTORIES: [&str; 5] = [
    "src",
    "tests",
    "fuzz/fuzz_targets",
    "comparison/src",
    "comparison/tests",
];

/// The workspaces beside the crate: they are built apart, for what they need is heavy.
const OTHER_WORKSPACES: [&str; 2] = ["fuzz", "comparison"];

fn crate_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative_path)
}

fn crate_file(relative_path: &str) -> String {
    fs::read_to_string(crate_path(relative_path)).unwrap()
}

/// Every `.rs` file under `directory`, however deep; none when it does not exist.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !directory.exists() {
        return files;
    }
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of one `[section]` of a TOML file, comments and blank lines left out.
fn toml_section_lines(toml_text: &str, section_header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside_section = false;
    for line in toml_text.lines() {
        let trimmed = line.trim();
        let is_section_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section_header {
            is_inside_section = trimmed == section_header;
            continue;
        }
        let is_meaningful = !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_inside_section && is_meaningful {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}

/// The lines that rustdoc hides in the Rust examples of a page. Whoever reads the page alone sees
/// them as they are.
fn hidden_example_lines(markdown: &str) -> Vec<&str> {
    let mut hidden_lines = Vec::new();
    let mut is_inside_block = false;
    let mut is_rust = false;
    for line in markdown.lines() {
        if let Some(language) = line.trim_start().strip_prefix("```") {
            is_inside_block = !is_inside_block;
            // For rustdoc, a block of no language is Rust.
            is_rust = is_inside_block && (language.is_empty() || language.starts_with("rust"));
            continue;
        }
        let code = line.trim_start();
        if is_rust && (code == "#" || code.starts_with("# ")) {
            hidden_lines.push(line);
        }
    }
    hidden_lines
}

/// An example is read on a page as often as it is run: nothing of it is hidden.
#[test]
fn derived_the_examples_of_the_readme_are_shown_whole() {
    let readme = crate_file("README.md");
    assert!(readme.contains("```rust\n"));
    assert_eq!(hidden_example_lines(&readme), Vec::<&str>::new());
}

#[test]
fn breaking_a_hidden_line_of_an_example_is_found() {
    let page = "\
# Title
```sh
# a comment
```
```rust
# use hidden;
#[test]
    #
shown();
```
# End
";
    assert_eq!(hidden_example_lines(page), ["# use hidden;", "    #"]);
}

/// A library that asks for one exact version of another stops whoever needs a later one.
#[test]
fn derived_no_dependency_is_held_at_one_version() {
    let manifest = crate_file("Cargo.toml");
    for dependency in toml_section_lines(&manifest, "[dependencies]") {
        assert!(!dependency.contains("\"="), "{dependency}");
    }
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let mut file_count = 0;
    for directory in SOURCE_DIRECTORIES {
        for path in rust_files_under(&crate_path(directory)) {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
            file_count += 1;
        }
    }
    assert_ne!(file_count, 0);
}

#[test]
fn derived_every_workspace_is_under_the_lints_of_the_crate() {
    let crate_manifest = crate_file("Cargo.toml");
    for section_header in ["[lints.rust]", "[lints.clippy]"] {
        let crate_lints = toml_section_lines(&crate_manifest, section_header);
        assert_ne!(crate_lints.len(), 0, "{section_header}");
        for workspace in OTHER_WORKSPACES {
            let manifest = crate_file(&format!("{workspace}/Cargo.toml"));
            let lints = toml_section_lines(&manifest, section_header);
            assert_eq!(lints, crate_lints, "{section_header} of {workspace}");
        }
    }
}

/// `cargo deny check` runs in every workspace, each with the policy beside its manifest.
#[test]
fn derived_every_workspace_has_the_dependency_policy_of_the_crate() {
    let crate_policy = crate_file("deny.toml");
    // What one of them meets twice is allowed there only: the rules are compared.
    let denials = |policy: &str| {
        let mut lines = toml_section_lines(policy, "[bans]");
        lines.retain(|line| line.ends_with("\"deny\""));
        lines
    };
    assert_ne!(denials(&crate_policy).len(), 0);
    for workspace in OTHER_WORKSPACES {
        let policy = crate_file(&format!("{workspace}/deny.toml"));
        for section_header in ["[graph]", "[advisories]", "[sources]"] {
            let crate_rules = toml_section_lines(&crate_policy, section_header);
            assert_ne!(crate_rules.len(), 0, "{section_header}");
            let rules = toml_section_lines(&policy, section_header);
            assert_eq!(rules, crate_rules, "{section_header} of {workspace}");
        }
        assert_eq!(denials(&policy), denials(&crate_policy), "{workspace}");
    }
}

/// The names of the functions of `source` that give a [`Salt`], each with the line before it.
fn makers_of_a_salt(source: &str) -> Vec<(&str, &str)> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let mut makers = Vec::new();
    for (place, line) in lines.iter().enumerate() {
        let gives_a_salt = line.contains("-> Salt ") || line.contains("-> Result<Salt,");
        let Some((_, after_name)) = line.split_once("fn ").filter(|_| gives_a_salt) else {
            continue;
        };
        let name = after_name.split('(').next().unwrap();
        // What stands over it, past `#[must_use]`.
        let mut above = lines[..place].iter().rev();
        makers.push((name, *above.find(|over| **over != "#[must_use]").unwrap()));
    }
    makers
}

/// A salt that others know lets a false set of coins pass. The system draws it, or an option whose name says the danger lets the
/// caller choose it: there is no third way, and none that takes the secret out.
#[test]
fn breaking_a_known_salt_is_out_of_reach_without_the_insecure_option() {
    let source = crate_file("src/coin_hash.rs");
    let makers = makers_of_a_salt(&source);
    let guard = "#[cfg(any(test, feature = \"insecure-fixed-secrets\"))]";
    assert_eq!(makers[0], ("from_bytes", guard));
    let names: Vec<&str> = makers.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["from_bytes", "from_operating_system"]);

    let methods = source.split_once("impl Salt {").unwrap().1;
    let methods = methods.split_once("\n}\n").unwrap().0;
    assert_eq!(methods.matches("fn ").count(), names.len(), "{methods}");

    let features = toml_section_lines(&crate_file("Cargo.toml"), "[features]");
    assert_eq!(features, ["insecure-fixed-secrets = []"]);
}

/// A figure of the README with its unit: `**2.8 ms**`, `842,865 bytes`.
fn figure_of(cell: &str) -> Option<(f64, String)> {
    let without_marks = cell.replace("**", "").replace(',', "");
    let (number, unit) = without_marks.trim().split_once(' ')?;
    Some((number.parse().ok()?, unit.to_owned()))
}

/// What is wrong in a line that compares this crate with another: a figure that is missing, or a gain that is not the one of its
/// two figures.
fn fault_of_comparison(line: &str) -> Option<&'static str> {
    /// The figures are rounded, so their ratio is known to one part in fifty.
    const ROUNDING: f64 = 0.02;
    let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
    let [_, ours, theirs, gain] = cells[..] else {
        return Some("not four cells");
    };
    let (Some((our_figure, our_unit)), Some((their_figure, their_unit))) =
        (figure_of(ours), figure_of(theirs))
    else {
        return Some("a figure is missing");
    };
    let Some((stated, word)) = gain.split_once("× ") else {
        return Some("no gain");
    };
    let is_ours_ahead = our_figure < their_figure;
    if is_ours_ahead == (word == "slower") || our_unit != their_unit {
        return Some("the wrong side");
    }
    let ratio = (their_figure / our_figure).max(our_figure / their_figure);
    let is_that_ratio = stated.parse().is_ok_and(|stated: f64| {
        let decimals = stated_decimals(gain);
        (ratio - stated).abs() <= 0.5 * 0.1_f64.powi(decimals) + ratio * ROUNDING
    });
    (!is_that_ratio).then_some("another ratio")
}

/// How many digits follow the point of the first number of `text`.
fn stated_decimals(text: &str) -> i32 {
    let after_point = text.split_once('.').map_or("", |(_, digits)| digits);
    let digits = after_point.chars().take_while(char::is_ascii_digit).count();
    i32::try_from(digits).unwrap()
}

/// Each line of the tables of the README has its two figures, and says what they say.
#[test]
fn derived_the_comparisons_of_the_readme_have_their_figures() {
    let readme = crate_file("README.md");
    let comparisons: Vec<&str> = readme
        .lines()
        .filter(|line| line.starts_with('|') && line.contains('×'))
        .collect();
    assert_eq!(comparisons.len(), 4);
    for line in comparisons {
        assert_eq!(fault_of_comparison(line), None, "{line}");
    }
    for (line, fault) in [
        (
            "| Read it | to be measured | 326 µs | 1.18× faster |",
            "a figure is missing",
        ),
        ("| Read it | **276 µs** | 326 µs | |", "no gain"),
        (
            "| Read it | **276 µs** | 326 µs | 1.4× faster |",
            "another ratio",
        ),
        (
            "| Read it | 326 µs | 276 µs | 1.18× faster |",
            "the wrong side",
        ),
        (
            "| Read it | **276 ns** | 326 µs | 1.18× faster |",
            "the wrong side",
        ),
    ] {
        assert_eq!(fault_of_comparison(line), Some(fault), "{line}");
    }
}

/// A target its manifest does not declare is never built, and nothing says so.
#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = crate_file("fuzz/Cargo.toml");
    for target in rust_files_under(&crate_path("fuzz/fuzz_targets")) {
        let file_name = target.file_name().unwrap().to_str().unwrap();
        let declaration = format!("path = \"fuzz_targets/{file_name}\"");
        assert!(manifest.contains(&declaration), "{file_name}");
    }
}
