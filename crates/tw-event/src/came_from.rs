//! Under which names a Wazuh alert tells where something came from, as paths
//! below its `data`. They stand here once: whoever looks for a source and whoever
//! leaves guests out must know the same ones.

/// The side of a connection that began it: generic decoders, and those for UniFi.
pub const CONNECTION: [&str; 3] = ["srcip", "src", "unifi_src_client_ip"];
/// The client that a UniFi event is about.
pub const UNIFI_CLIENT: &str = "unifi_client_ip";
/// From where somebody signed in to Windows.
pub const WINDOWS_SIGN_IN: &str = "win.eventdata.ipAddress";
/// Who began a connection that Sysmon saw.
pub const WINDOWS_CONNECTION: &str = "win.eventdata.sourceIp";

/// All of them.
pub fn all() -> impl Iterator<Item = &'static str> {
    let others = [UNIFI_CLIENT, WINDOWS_SIGN_IN, WINDOWS_CONNECTION];
    CONNECTION.into_iter().chain(others)
}
