//! hushwatch-index: the parts of the OpenSearch HTTP API that a Wazuh
//! manager and dashboard use, over hushwatch-index-store, and a search page.
#![forbid(unsafe_code)]

pub mod api;
pub mod attention;
pub mod auth;
pub mod counts;
pub mod devices;
pub mod docs;
pub mod http;
pub mod platform;
pub mod search;
pub mod security;
pub mod ui;

use auth::Users;
use hushwatch_index_store::store::Store;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;

/// Everything a request needs.
pub struct App {
    pub store: Arc<Store>,
    pub users: Users,
    pub cluster: String,
    pub node: String,
    pub address: String,
    pub cursors: Mutex<search::Cursors>,
    /// What the engine reports about devices, and orders for it.
    pub desk: Mutex<devices::Desk>,
    /// What it reports about hosts that need attention.
    pub board: Mutex<attention::Board>,
    /// Bounds how many requests work at once; the rest wait.
    pub slots: Semaphore,
}

impl App {
    pub fn new(store: Arc<Store>, users: Users) -> App {
        App {
            store,
            users,
            cluster: "hushwatch".into(),
            node: "hushwatch-index".into(),
            address: "127.0.0.1:9200".into(),
            cursors: Mutex::default(),
            desk: Mutex::default(),
            board: Mutex::new(attention::Board::new()),
            slots: Semaphore::new(32),
        }
    }
}
