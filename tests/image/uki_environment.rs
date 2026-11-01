//! Opt-in host fixture. Builds the actual pinned tool image, then runs packaging
//! tests without booting a VM, adding capabilities or mounting a Docker socket.
use super::*;

#[test]
#[ignore = "Docker, network for pinned packages/toolchain, and an existing EFI kernel artifact required"]
fn pinned_uki_packaging_environment() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let manifest = Manifest::parse(&fs::read(root.join("manifest.toml")).unwrap()).unwrap();
    let recipe = crate::prepare(&manifest).unwrap();
    let dockerfile = fs::read_to_string(root.join("image/Dockerfile")).unwrap();
    let inputs = Inputs::new(&manifest, &recipe, &dockerfile).unwrap();
    let output = root.join("target/image/validation/uki");
    fs::create_dir_all(&output).unwrap();
    let context = tempfile::tempdir_in(&output).unwrap();
    for (name, content) in &inputs.files {
        fs::write(context.path().join(name), content).unwrap();
    }
    let mut build = Command::new("docker");
    build
        .args(["build", "--platform", recipe::PLATFORM, "--iidfile"])
        .arg(output.join("image.id"));
    for (key, value) in &inputs.args {
        build.arg("--build-arg").arg(format!("{key}={value}"));
    }
    run(build.arg(context.path()), "UKI pinned tool image").unwrap();
    let image = fs::read_to_string(output.join("image.id")).unwrap();
    let user = format!("{}:{}", host_id("-u").unwrap(), host_id("-g").unwrap());
    let mut test = Command::new("docker");
    test.args([
        "run",
        "--rm",
        "--platform",
        recipe::PLATFORM,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        &user,
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=512m",
        "--workdir=/work",
    ]);
    for (path, destination, readonly) in [
        (root.clone(), "/work", true),
        (root.join("target/image/cache/cargo"), "/cargo", false),
        (root.join("target/image/cache/target"), "/target", false),
    ] {
        test.arg("--mount")
            .arg(bind(&path, destination, readonly).unwrap());
    }
    test.args([
        "--env",
        "NODEKIT_TEST_KERNEL=/work/target/image/artifacts/kernel/current/bzImage",
    ])
    .arg(image.trim())
    .args([
        "cargo",
        "test",
        "--offline",
        "--locked",
        "-p",
        "image",
        "real_",
        "--",
        "--ignored",
        "--nocapture",
    ]);
    run(&mut test, "unprivileged UKI packaging fixture").unwrap();
}
