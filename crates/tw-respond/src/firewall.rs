//! What can block.

use std::net::IpAddr;

/// A block to be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The action's own number, to be stored with it.
    pub id: String,
    pub address: IpAddr,
    /// How long it is to last from now.
    pub secs: i64,
}

/// One that is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The action's number, where the firewall can store one.
    pub id: Option<String>,
    pub address: IpAddr,
    /// What the firewall calls it.
    pub handle: String,
}

impl Held {
    pub fn is(&self, id: &str, address: IpAddr) -> bool {
        self.id
            .as_ref()
            .map_or(self.address == address, |i| i == id)
    }
}

/// Every call ends within a few seconds, and touches only what this program
/// has made.
pub trait Firewall: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether it can block this address at all.
    fn takes(&self, a: IpAddr) -> Result<(), String>;
    fn make(&self, b: &Block) -> Result<(), String>;
    /// All blocks of this program's that are there now.
    fn ours(&self) -> Result<Vec<Held>, String>;
    /// Takes one away. That it is already gone is no failure.
    fn lift(&self, h: &Held) -> Result<(), String>;
}
