//! Produce a CycloneDX inventory of the entire local Cargo resolution,
//! including test dependencies and target-specific dependencies.
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata: Value = serde_json::from_reader(std::io::stdin().lock())?;
    let packages = metadata["packages"].as_array().expect("packages");
    let root = metadata["resolve"]["root"]
        .as_str()
        .expect("run from the library workspace root");
    let workspace = Path::new(metadata["workspace_root"].as_str().unwrap());
    let mut ids = BTreeMap::new();
    let mut components = BTreeMap::new();
    for pkg in packages {
        let id = pkg["id"].as_str().unwrap();
        let name = pkg["name"].as_str().unwrap();
        let version = pkg["version"].as_str().unwrap();
        let purl = format!("pkg:cargo/{name}@{version}");
        let mut entry = json!({"type":"library","bom-ref":purl,"name":name,"version":version});
        if pkg["source"] == "registry+https://github.com/rust-lang/crates.io-index" {
            entry["purl"] = json!(purl);
        } else if name == "usg-iped" {
            assert!(pkg["source"].is_null());
            assert!(
                metadata["workspace_members"]
                    .as_array()
                    .unwrap()
                    .contains(&pkg["id"])
            );
            assert_eq!(
                Path::new(pkg["manifest_path"].as_str().unwrap()),
                workspace.join("apps/usg-iped/Cargo.toml")
            );
            entry["type"] = json!("application");
        } else if id != root {
            assert!(pkg["source"].is_null());
            let manifest = Path::new(pkg["manifest_path"].as_str().unwrap());
            let relative = manifest.strip_prefix(workspace)?;
            let directory = format!("vendor/{name}-{version}");
            assert_eq!(relative, Path::new(&directory).join("Cargo.toml"));
            entry["properties"] = json!([{"name":"usg-ipe:vendored-path","value":directory}]);
        }
        assert!(components.insert(purl.clone(), entry).is_none());
        ids.insert(id, purl);
    }
    let main = components.remove(&ids[root]).unwrap();
    let mut dependencies = BTreeMap::new();
    for node in metadata["resolve"]["nodes"].as_array().unwrap() {
        let reference = &ids[node["id"].as_str().unwrap()];
        let mut edges: Vec<_> = node["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| &ids[d.as_str().unwrap()])
            .collect();
        edges.sort();
        edges.dedup();
        dependencies.insert(reference, json!({"ref":reference,"dependsOn":edges}));
    }
    assert_eq!(ids.len(), dependencies.len());
    let bom = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"component":main},"components":components.into_values().collect::<Vec<_>>(),
 "dependencies":dependencies.into_values().collect::<Vec<_>>()});
    println!("{}", serde_json::to_string_pretty(&bom)?);
    Ok(())
}
