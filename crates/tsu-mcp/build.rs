fn main() {
    #[cfg(windows)]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set("ProductName", "TSU Android Kitchen MCP");
        res.set("FileDescription", "TSU Android Kitchen Native Rust MCP Server");
        res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
        res.set("FileVersion", env!("CARGO_PKG_VERSION"));
        res.set("OriginalFilename", "tsu-mcp.exe");
        res.set("InternalName", "tsu-mcp");
        if let Err(e) = res.compile() {
            println!("cargo:warning=Failed to embed Windows PE version resource for tsu-mcp: {e}");
        }
    }
}
