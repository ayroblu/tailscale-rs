//! Starting a device from a remembered netmap.

use std::{path::Path, time::Duration};

use tailscale::{
    Config, Device,
    keys::{NodeKeyPair, NodePublicKey, NodeState},
};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

/// A device whose control server cannot be reached still learns its address and peers from
/// the netmap it remembered, here one whose peers came as a change in a second response,
/// unless that netmap belongs to another node.
#[tokio::test]
async fn starts_from_remembered_netmap_while_control_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("netmap.json");

    let mut config = Config::default_with_key_file(dir.path().join("keys.json"))
        .await
        .unwrap();
    config.control_server_url = "http://127.0.0.1:1".parse().unwrap();
    config.netmap_cache_file = Some(cache.clone());
    let own_key = NodeState::from(&config.key_state).node_keys.public;

    remember(&cache, &own_key).await;
    let device = Device::new(&config, None).await.unwrap();

    let address = timeout(WAIT, device.ipv4_addr()).await.unwrap().unwrap();
    assert_eq!(address.to_string(), "100.64.0.1");

    let peer = timeout(
        WAIT,
        device.peer_by_tailnet_ip("100.64.0.2".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(peer.hostname, "pi");
    assert_eq!(peer.derp_region.map(|region| region.0.get()), Some(8));

    device.shutdown(Some(WAIT)).await;

    remember(&cache, &NodeKeyPair::random().public).await;
    let device = Device::new(&config, None).await.unwrap();

    assert!(
        timeout(Duration::from_millis(500), device.ipv4_addr())
            .await
            .is_err()
    );
}

async fn remember(cache: &Path, self_key: &NodePublicKey) {
    let responses = [
        serde_json::json!({
            "Node": {
                "ID": 1,
                "StableID": "self",
                "Name": "phone.example.ts.net.",
                "Key": self_key.to_string(),
                "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
            },
            "DERPMap": {
                "Regions": {
                    "8": {
                        "RegionID": 8,
                        "RegionCode": "lhr",
                        "RegionName": "London",
                        "Nodes": [{
                            "Name": "8a",
                            "RegionID": 8,
                            "HostName": "derp.invalid",
                        }],
                    },
                },
            },
            "ControlDialPlan": {
                "Candidates": [{ "IP": "192.0.2.1", "DialTimeoutSec": 1.0 }],
            },
        }),
        serde_json::json!({
            "PeersChanged": [{
                "ID": 2,
                "StableID": "peer",
                "Name": "pi.example.ts.net.",
                "Key": NodeKeyPair::random().public.to_string(),
                "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
                "HomeDERP": 8,
            }],
        }),
    ];

    let remembered: Vec<u8> = responses
        .iter()
        .flat_map(|response| {
            let json = response.to_string().into_bytes();
            [(json.len() as u32).to_le_bytes().to_vec(), json].concat()
        })
        .collect();

    tokio::fs::write(cache, remembered).await.unwrap();
}
