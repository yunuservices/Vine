pub mod bridge;
mod bungee;
mod client_queue;
mod connection;
pub mod forwarding;
mod login;
mod readers;
mod suggestions;
mod switch;
mod task;
mod tunnel;

pub use bridge::{BackendBridge, BridgeError};

use crate::config::{BackendConfig, RoutingConfig};
use std::collections::HashMap;
use std::sync::RwLock;

struct Routes {
    routing: RoutingConfig,
    servers: HashMap<String, BackendConfig>,
}

pub struct Router {
    routes: RwLock<Routes>,
}

impl Router {
    pub fn new(routing: RoutingConfig, servers: HashMap<String, BackendConfig>) -> Self {
        Self {
            routes: RwLock::new(Routes { routing, servers }),
        }
    }

    /// Takes new routes; players already online keep the servers they were given
    pub fn reload(&self, routing: RoutingConfig, servers: HashMap<String, BackendConfig>) {
        let mut routes = self
            .routes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *routes = Routes { routing, servers };
    }

    /// Servers to try, in order, for a player who connected with this hostname
    pub fn servers_for(&self, virtual_host: &str) -> Vec<(String, BackendConfig)> {
        let routes = self
            .routes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        routes
            .routing
            .servers_for(virtual_host)
            .iter()
            .filter_map(|name| Some((name.clone(), routes.servers.get(name)?.clone())))
            .collect()
    }
}
