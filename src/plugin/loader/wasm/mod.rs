pub mod wasm_host;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::PluginConfig;
use crate::plugin::api::PluginMetadata;
use wasm_host::state::ProxyPluginContext;
pub use wasm_host::{PluginRuntime, WasmPlugin};

pub struct WasmPluginLoader {
    runtime: tokio::sync::OnceCell<PluginRuntime>,
    settings: PluginConfig,
    data_root: PathBuf,
}

impl WasmPluginLoader {
    pub fn new(
        settings: PluginConfig,
        data_root: PathBuf,
    ) -> Result<Self, wasm_host::PluginInitError> {
        Ok(Self {
            runtime: tokio::sync::OnceCell::new(),
            settings,
            data_root,
        })
    }

    pub fn settings(&self) -> &PluginConfig {
        &self.settings
    }

    pub fn can_load(&self, path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("wasm"))
            .unwrap_or(false)
    }

    pub async fn load(
        &self,
        path: &Path,
        proxy: Option<ProxyPluginContext>,
    ) -> Result<(Arc<WasmPlugin>, PluginMetadata), wasm_host::PluginInitError> {
        let runtime = self
            .runtime
            .get_or_try_init(|| async {
                PluginRuntime::new(self.settings.clone(), self.data_root.clone())
            })
            .await?;
        runtime.init_plugin(path, proxy).await
    }
}
