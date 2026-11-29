use super::*;

fn references<'a>(
    content: &'a str,
    index: &PbxObjectIndex<'a>,
    object: &str,
    property: &str,
) -> Vec<&'a str> {
    index
        .block(content, object)
        .and_then(|block| property_value(block, property))
        .unwrap_or("")
        .split(|ch: char| !ch.is_ascii_hexdigit())
        .filter(|value| value.len() == 24)
        .collect()
}

pub(super) fn target_link<'a>(
    content: &'a str,
    target: &str,
    package: &str,
    product: &str,
    name: &str,
    path: &str,
) -> Result<Cow<'a, str>, LpmError> {
    let project = find_project_object_id(content)
        .ok_or_else(|| LpmError::Registry("Missing Xcode project object".into()))?;
    let initial_index = PbxObjectIndex::build(content);

    let needs_project_ref =
        !references(content, &initial_index, &project, "packageReferences").contains(&package);
    let target_product_deps = references(
        content,
        &initial_index,
        target,
        "packageProductDependencies",
    );
    // Each target can have its own product object for the same local package.
    let resolved_product = target_product_deps
        .iter()
        .copied()
        .find(|id| {
            initial_index.block(content, id).is_some_and(|block| {
                property_value(block, "productName")
                    .is_some_and(|value| value.trim_matches('"') == name)
                    && property_value(block, "package")
                        .is_none_or(|value| value.starts_with(package))
            })
        })
        .unwrap_or(product)
        .to_owned();
    let needs_product_dep = !target_product_deps.contains(&resolved_product.as_str());
    let existing_phase = find_frameworks_phase_indexed(content, &initial_index, target);
    let has_framework_file = existing_phase.as_deref().is_some_and(|phase| {
        references(content, &initial_index, phase, "files")
            .iter()
            .any(|id| {
                initial_index
                    .block(content, id)
                    .and_then(|block| property_value(block, "productRef"))
                    .is_some_and(|value| value.starts_with(&resolved_product))
            })
    });

    // Fast path: everything is already linked — zero copies.
    if !needs_project_ref && !needs_product_dep && has_framework_file {
        return Ok(Cow::Borrowed(content));
    }

    // Batched fast path: when the Frameworks build phase already exists, plan
    // all missing insertions against `initial_index` and apply in a single pass.
    if let Some(phase) = existing_phase {
        let mut edits = Vec::with_capacity(4);
        let mut objects_line_start = None;
        if needs_project_ref {
            edits.push(plan_or_create_array_property_insert(
                content,
                &initial_index,
                &project,
                "packageReferences",
                &format!("\t\t\t\t{package} /* XCLocalSwiftPackageReference \"{path}\" */,"),
                "mainGroup",
            )?);
        }
        if needs_product_dep {
            edits.push(plan_or_create_array_property_insert(
                content,
                &initial_index,
                target,
                "packageProductDependencies",
                &format!("\t\t\t\t{resolved_product} /* {name} */,"),
                "dependencies",
            )?);
        }
        if !has_framework_file {
            let build = generate_object_id();
            edits.push(plan_section_insert(
                content,
                &mut objects_line_start,
                "PBXBuildFile",
                &format!(
                    "\t\t{build} /* {name} in Frameworks */ = {{isa = PBXBuildFile; productRef = {resolved_product} /* {name} */; }};"
                ),
            )?);
            edits.push(plan_or_create_array_property_insert(
                content,
                &initial_index,
                &phase,
                "files",
                &format!("\t\t\t\t{build} /* {name} in Frameworks */,"),
                "buildActionMask",
            )?);
        }
        return Ok(Cow::Owned(apply_insertions(content, edits)));
    }

    let mut edited = content.to_owned();
    if needs_project_ref {
        edited = insert_or_create_array_property(
            &edited,
            &project,
            "packageReferences",
            &format!("\t\t\t\t{package} /* XCLocalSwiftPackageReference \"{path}\" */,"),
            "mainGroup",
        )?;
    }
    if needs_product_dep {
        edited = insert_or_create_array_property(
            &edited,
            target,
            "packageProductDependencies",
            &format!("\t\t\t\t{resolved_product} /* {name} */,"),
            "dependencies",
        )?;
    }
    let phase = generate_object_id();
    edited = insert_in_section_or_create(
        &edited,
        "PBXFrameworksBuildPhase",
        &format!(
            "\t\t{phase} /* Frameworks */ = {{\n\t\t\tisa = PBXFrameworksBuildPhase;\n\t\t\tbuildActionMask = 2147483647;\n\t\t\tfiles = (\n\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t}};"
        ),
    )?;
    edited = insert_or_create_array_property(
        &edited,
        target,
        "buildPhases",
        &format!("\t\t\t\t{phase} /* Frameworks */,"),
        "isa",
    )?;
    let build = generate_object_id();
    edited = insert_in_section_or_create(
        &edited,
        "PBXBuildFile",
        &format!(
            "\t\t{build} /* {name} in Frameworks */ = {{isa = PBXBuildFile; productRef = {resolved_product} /* {name} */; }};"
        ),
    )?;
    edited = insert_or_create_array_property(
        &edited,
        &phase,
        "files",
        &format!("\t\t\t\t{build} /* {name} in Frameworks */,"),
        "buildActionMask",
    )?;
    Ok(Cow::Owned(edited))
}
