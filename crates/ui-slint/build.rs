fn main() {
    slint_build::compile("ui/app.slint").expect("ui/app.slint should compile");

    // The icon Explorer and the taskbar show for carbon.exe.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("assets/carbon.ico");
        resource.compile().expect("the app icon should embed");
    }
}
