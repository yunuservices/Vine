use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

use crate::auth::{Authenticator, KeyStore};
use crate::backend::Router;
use crate::backend::forwarding::ForwardingHelper;
use crate::client::ClientHandler;
use crate::command::{CommandDispatcher, CommandSender, ProxyCommandSource};
use crate::config::{Config, ForwardingMode};
use crate::i18n::translate;
use crate::network;
use crate::security::{Admission, ConnectionRateLimiter};
use crate::session::{PlayerAction, SessionManager, send_reliably};
use crate::status::{StatusHandler, StatusIconManager};
use crate::telemetry;

pub struct ProxyServer {
    config: Arc<RwLock<Arc<Config>>>,
    keystore: Option<Arc<KeyStore>>,
    authenticator: Arc<Authenticator>,
    rate_limiter: Arc<ConnectionRateLimiter>,
    status_handler: Arc<RwLock<Arc<StatusHandler>>>,
    router: Arc<Router>,
    online_players: Arc<AtomicUsize>,
    session_manager: Arc<SessionManager>,
    command_dispatcher: Arc<CommandDispatcher>,
    plugin_manager: Arc<crate::plugin::PluginManager>,
}

fn build_status_handler(config: &Config) -> Arc<StatusHandler> {
    let server_icons: HashMap<String, String> = config
        .servers
        .iter()
        .filter_map(|(name, s)| s.icon_path.as_ref().map(|p| (name.clone(), p.clone())))
        .collect();

    let icon_manager = Arc::new(StatusIconManager::new(
        config.motd.icon_path.clone(),
        server_icons,
        config.routing.forced_host_firsts(),
        config.routing.first_server().to_string(),
    ));

    Arc::new(StatusHandler::new(
        config.motd.clone(),
        icon_manager,
        config.servers.clone(),
        config.routing.forced_host_firsts(),
        config.server.versions,
    ))
}

fn read<T: Clone>(lock: &RwLock<T>) -> T {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn replace<T>(lock: &RwLock<T>, value: T) {
    *lock
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
}

/// Settings `/vine reload` cannot change while the proxy runs
fn needs_restart(old: &Config, new: &Config) -> Vec<&'static str> {
    let same = |a: Result<toml::Value, _>, b: Result<toml::Value, _>| a.ok() == b.ok();
    let mut changed = Vec::new();
    if old.server.bind_address != new.server.bind_address {
        changed.push("server.bind_address");
    }
    if old.server.online_mode != new.server.online_mode {
        changed.push("server.online_mode");
    }
    if !same(
        toml::Value::try_from(&old.bedrock),
        toml::Value::try_from(&new.bedrock),
    ) {
        changed.push("[bedrock]");
    }
    if !same(
        toml::Value::try_from(&old.plugins),
        toml::Value::try_from(&new.plugins),
    ) {
        changed.push("[plugins]");
    }
    changed
}

impl ProxyServer {
    pub fn new(config: Config, config_path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let config = Arc::new(config);
        let keystore = if config.server.online_mode {
            Some(Arc::new(KeyStore::new()?))
        } else {
            None
        };
        let authenticator = Arc::new(Authenticator::new());

        let rate_limiter = Arc::new(ConnectionRateLimiter::new(
            config.security.rate_limit_enabled,
            config.security.max_connections_per_sec,
            config.security.connection_burst,
        ));

        let online_players = Arc::new(AtomicUsize::new(0));
        let session_manager = Arc::new(SessionManager::new());
        let command_dispatcher = Arc::new(CommandDispatcher::new());

        let status_handler = Arc::new(RwLock::new(build_status_handler(&config)));

        let router = Arc::new(Router::new(config.routing.clone(), config.servers.clone()));

        let plugins_dir = PathBuf::from(&config.plugins.plugin_dir);
        let plugin_manager =
            crate::plugin::PluginManager::new(plugins_dir, config.plugins.clone())?;
        plugin_manager.init_proxy_context(
            config.clone(),
            session_manager.clone(),
            command_dispatcher.clone(),
        );

        let live_config = Arc::new(RwLock::new(config.clone()));
        let runtime = command_dispatcher.runtime().clone();
        runtime.set_config(config);
        {
            let live_config = live_config.clone();
            let status = status_handler.clone();
            let router = router.clone();
            let rate_limiter = rate_limiter.clone();
            let runtime = Arc::downgrade(&runtime);
            command_dispatcher
                .runtime()
                .set_reload_handler(Arc::new(move || {
                    if !config_path.exists() {
                        return Err(format!("'{}' does not exist", config_path.display()));
                    }
                    let config =
                        Arc::new(Config::load_or_create(&config_path).map_err(|e| e.to_string())?);
                    let changed = needs_restart(&read::<Arc<Config>>(&live_config), &config);
                    if !changed.is_empty() {
                        warn!(
                            "Changes to {} take effect after a restart",
                            changed.join(", ")
                        );
                    }
                    router.reload(config.routing.clone(), config.servers.clone());
                    replace(&status, build_status_handler(&config));
                    rate_limiter.reload(
                        config.security.rate_limit_enabled,
                        config.security.max_connections_per_sec,
                        config.security.connection_burst,
                    );
                    replace(&live_config, config.clone());
                    if let Some(runtime) = runtime.upgrade() {
                        runtime.set_config(config.clone());
                    }
                    info!("Reloaded '{}'", config_path.display());
                    Ok(config)
                }));
        }

        Ok(Self {
            config: live_config,
            keystore,
            authenticator,
            rate_limiter,
            status_handler,
            router,
            online_players,
            session_manager,
            command_dispatcher,
            plugin_manager,
        })
    }

    fn config(&self) -> Arc<Config> {
        read(&self.config)
    }

    /// Run the proxy listener loop
    pub async fn run(
        &self,
        shutdown_tx: broadcast::Sender<()>,
        started: Instant,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut shutdown_rx = shutdown_tx.subscribe();
        network::adjust_file_descriptor_limit();
        let startup = self.config();
        let bind_addr = &startup.server.bind_address;
        let listener = network::create_tcp_listener(bind_addr, &startup.network)?;

        info!(
            "Vine {} for Minecraft {}",
            env!("CARGO_PKG_VERSION"),
            crate::protocol::ProtocolVersion::supported_range()
        );
        info!(
            "Vine Minecraft Proxy is listening on {} ({})",
            bind_addr,
            if startup.server.online_mode {
                "online mode"
            } else {
                "offline mode"
            }
        );
        if !startup.server.online_mode {
            warn!(
                "Online mode is off: players are not checked against Mojang, so anyone can join under any name"
            );
        }
        debug!(
            "Networking: TCP_NODELAY {}, keepalive {}s, PROXY protocol {}, handshake timeout {}s, login timeout {}s, backend connect timeout {}s, compression level {} above {} bytes",
            startup.network.tcp_nodelay,
            startup.network.tcp_keepalive_secs,
            startup.network.proxy_protocol,
            startup.network.client_handshake_timeout_secs,
            startup.network.client_login_timeout_secs,
            startup.network.backend_connect_timeout_secs,
            startup.server.compression_level,
            startup.server.compression_threshold
        );
        let servers = startup.sorted_servers();
        let width = servers
            .iter()
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or(0);
        info!("Servers:");
        for (name, server) in servers {
            let role = match startup.routing.try_servers.iter().position(|n| n == name) {
                Some(0) => " (joined first)".to_string(),
                Some(i) => format!(" (tried #{})", i + 1),
                None => String::new(),
            };
            let forwarding = match server.forwarding {
                ForwardingMode::None => "no forwarding",
                ForwardingMode::BungeeCord => "BungeeCord forwarding",
                ForwardingMode::Velocity => "Velocity forwarding",
                ForwardingMode::Vine => "Vine forwarding",
            };
            info!("  {name:<width$}  {}, {forwarding}{role}", server.address);
            if server.forwarding == ForwardingMode::Vine
                && let Some(key) = server
                    .secret
                    .as_deref()
                    .and_then(|secret| ForwardingHelper::get_vine_public_key_hex(secret).ok())
            {
                info!(
                    "  {:width$}  Vine public key: {key} (networking.proxy.vine.public_key on Pumpkin)",
                    ""
                );
            }
        }
        if startup.telemetry.enabled {
            info!(
                "Telemetry is on: anonymous heartbeats go to {} every {}s",
                startup.telemetry.endpoint, startup.telemetry.interval_secs
            );
        }
        if startup.bedrock.enabled {
            info!(
                "Bedrock Edition: NetherNet on TCP/UDP {} (v{} / proto {})",
                startup.bedrock.bind_address,
                startup.bedrock.version_name,
                startup.bedrock.protocol_version
            );
        }

        let telemetry_handle = telemetry::start_telemetry(
            self.config.clone(),
            self.online_players.clone(),
            self.session_manager.clone(),
            self.plugin_manager.clone(),
            shutdown_rx.resubscribe(),
        );

        if startup.bedrock.enabled {
            let mut bedrock_cfg = startup.bedrock.clone();
            if bedrock_cfg.max_players == 0 {
                bedrock_cfg.max_players = startup.motd.max_players;
            }
            let online_players = self.online_players.clone();
            let bedrock_shutdown = shutdown_rx.resubscribe();

            tokio::spawn(async move {
                if let Err(e) = crate::bedrock::run_bedrock_listener(
                    bedrock_cfg,
                    online_players,
                    bedrock_shutdown,
                )
                .await
                {
                    error!("Bedrock listener terminated with error: {}", e);
                }
            });
        }

        let console_dispatcher = self.command_dispatcher.clone();
        let console_config = startup.clone();
        self.command_dispatcher
            .runtime()
            .set_shutdown_sender(shutdown_tx.clone());
        let console_session_manager = self.session_manager.clone();
        let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::unbounded_channel();

        std::thread::Builder::new()
            .name("console-stdin".to_string())
            .spawn(move || {
                let stdin = std::io::stdin();
                let mut line = String::new();
                while let Ok(n) = stdin.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if stdin_tx.send(line.trim().to_string()).is_err() {
                        break;
                    }
                    line.clear();
                }
            })
            .ok();

        let mut stdin_shutdown = shutdown_rx.resubscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stdin_shutdown.recv() => break,
                    cmd_opt = stdin_rx.recv() => {
                        match cmd_opt {
                            Some(trimmed) => {
                                if !trimmed.is_empty() {
                                    let source = ProxyCommandSource {
                                        sender: CommandSender::Console,
                                        config: console_dispatcher
                                            .runtime()
                                            .config()
                                            .unwrap_or_else(|| console_config.clone()),
                                        session_manager: console_session_manager.clone(),
                                    };
                                    console_dispatcher.handle_command(&source, &trimmed);
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        if startup.plugins.enabled {
            debug!("Loading plugins from '{}'...", startup.plugins.plugin_dir);
            if let Err(e) = self.plugin_manager.load_plugins().await {
                error!("Failed to load plugins: {}", e);
            }
        }

        info!(
            "Done ({:.2}s)! Type \"help\" for commands or \"end\" to stop",
            started.elapsed().as_secs_f64()
        );

        let mut client_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let config = self.config();
                            let keystore = self.keystore.clone();
                            let authenticator = self.authenticator.clone();
                            let status_handler = read(&self.status_handler);
                            let router = self.router.clone();
                            let online_players = self.online_players.clone();
                            let rate_limiter = self.rate_limiter.clone();
                            let session_manager = self.session_manager.clone();
                            let command_dispatcher = self.command_dispatcher.clone();
                            let plugin_manager = self.plugin_manager.clone();
                            let mut connection_shutdown = shutdown_tx.subscribe();

                            client_tasks.spawn(async move {
                                if let Err(e) = network::configure_client_socket(&stream, &config.network) {
                                    debug!("[{}] Failed to configure client socket: {}", peer_addr, e);
                                }

                                let mut stream = stream;
                                let mut effective_addr = peer_addr;
                                let mut leftover_bytes = Vec::new();

                                if config.network.proxy_protocol {
                                    if !config
                                        .network
                                        .proxy_protocol_trusted_proxies
                                        .iter()
                                        .filter_map(|entry| network::IpRange::parse(entry))
                                        .any(|range| range.contains(&peer_addr.ip()))
                                    {
                                        debug!("[{}] Dropped connection: peer is not a trusted PROXY protocol source", peer_addr);
                                        return;
                                    }

                                    let header_timeout = Duration::from_secs(config.network.client_handshake_timeout_secs);
                                    let header = tokio::select! {
                                        biased;
                                        _ = connection_shutdown.recv() => return,
                                        header = tokio::time::timeout(header_timeout, network::parse_proxy_protocol(&mut stream, peer_addr)) => header,
                                    };
                                    match header {
                                        Ok(Ok(res)) => {
                                             effective_addr = res.client_addr;
                                             leftover_bytes = res.leftover_bytes;
                                             debug!("[{}] PROXY protocol resolved client IP: {}", peer_addr, effective_addr);
                                        }
                                        Ok(Err(err)) => {
                                            warn!("[{}] Dropped connection: PROXY protocol error: {}", peer_addr, err);
                                            return;
                                        }
                                        Err(_) => {
                                            debug!("[{}] Dropped connection: PROXY protocol header timed out", peer_addr);
                                            return;
                                        }
                                    }
                                }

                                match rate_limiter.admit(&effective_addr.ip()) {
                                    Admission::Allowed => {}
                                    Admission::Limited => {
                                        warn!("[{}] Dropped connection: Rate limit exceeded", effective_addr);
                                        return;
                                    }
                                    Admission::TableFull { warn } => {
                                        if warn {
                                            warn!(
                                                "[{}] Dropped connection: rate limit table is full, refusing new addresses",
                                                effective_addr
                                            );
                                        }
                                        return;
                                    }
                                }

                                let handler = ClientHandler::new(
                                    effective_addr,
                                    config,
                                    keystore,
                                    authenticator,
                                    status_handler,
                                    router,
                                    online_players,
                                    session_manager,
                                    command_dispatcher,
                                    plugin_manager,
                                );

                                if let Err(err) = handler.handle(stream, leftover_bytes, connection_shutdown).await {
                                    debug!("[{}] Connection closed: {}", effective_addr, err);
                                }
                            });
                        }
                        Err(e) => {
                            error!("TCP listener accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                Some(res) = client_tasks.join_next(), if !client_tasks.is_empty() => {
                    if let Err(e) = res
                        && e.is_panic()
                    {
                        error!("Client connection task panicked: {}", e);
                    }
                }
                _ = shutdown_rx.recv() => break,
            }
        }
        client_tasks.detach_all();

        self.disconnect_players(startup.server.shutdown_timeout_secs)
            .await;

        if startup.plugins.enabled {
            self.plugin_manager.unload_plugins().await;
        }

        if let Some(handle) = telemetry_handle {
            let timeout_secs = startup.server.shutdown_timeout_secs.max(1);
            let _ = tokio::time::timeout(Duration::from_secs(timeout_secs), handle).await;
        }

        Ok(())
    }

    async fn disconnect_players(&self, timeout_secs: u64) {
        for session in self.session_manager.list_sessions() {
            let reason = translate(session.effective_locale(), "vine.shutdown", &[]);
            send_reliably(&session.action_tx, PlayerAction::Disconnect(reason));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
        while self.session_manager.count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
