#![cfg(not(feature = "mieru"))]

use std::sync::Arc;
use std::time::Duration;

use honk_config::node::Node;
use honk_outbound::ProxyRegistry;
use honk_outbound::proxy::{DialFailureScope, MissingProtocolHandler, dial_failure_scope};
use honk_outbound::runtime::{NodeRuntime, OutboundRuntimeRegistry, ProtocolRuntime};

#[tokio::test]
async fn mieru_has_no_backend_or_runtime_without_feature() {
    let node =
        Node::from_share_link("mierus://alice:secret@127.0.0.1?port=8964&protocol=TCP#mieru-off")
            .unwrap();
    assert!(!honk_outbound::descriptor::node_carries_udp(&node, |_| {
        None
    }));

    let generation = Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
    let fork = generation.fork_for_dns().unwrap();
    let mut ephemeral = NodeRuntime::try_ephemeral_guarded(&node).unwrap();
    for runtime in [
        generation.get(&node.id).unwrap(),
        fork.get(&node.id).unwrap(),
        ephemeral.runtime(),
    ] {
        assert!(matches!(runtime.runtime, ProtocolRuntime::None));
        assert_eq!(runtime.warm_counts().sessions, 0);
        assert!(runtime.is_warm_or_stateless_for(honk_outbound::proxy::WarmRequirement::Session));
        assert!(runtime.is_warm_or_stateless_for(honk_outbound::proxy::WarmRequirement::Udp));
    }

    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_millis(100);
    let target = "127.0.0.1:9".parse().unwrap();
    let err = registry
        .dial(&node, target, None, timeout)
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<MissingProtocolHandler>(),
        Some(MissingProtocolHandler(
            honk_config::types::NodeProtocol::Mieru
        ))
    ));
    assert_eq!(
        dial_failure_scope(err.as_ref()),
        DialFailureScope::LocalRejection
    );
    assert!(
        registry
            .dial_udp_transport(&node, target, None, timeout)
            .await
            .is_err()
    );
    assert!(
        registry
            .warm_session(Arc::clone(&generation), node.id, timeout)
            .await
            .is_err()
    );

    ephemeral.close().await.unwrap();
    fork.shutdown().await;
    generation.shutdown().await;
}
