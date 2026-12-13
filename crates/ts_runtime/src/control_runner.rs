use core::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use futures::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node, RegistrationError, StateUpdate,
    client::{
        HttpConn, PeerUpdate, handle_ping, map_stream_raw, parse_map_response, send_map_request,
    },
};
use ts_keys::NodePublicKey;

use crate::{
    Task,
    derp_latency::{self, DerpLatencyMeasurer},
    direct,
    env::Env,
    kv,
};

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    params: Params,
    state: RegState,

    endpoints: Vec<Endpoint>,
    opening: Opening,

    self_node: Option<Node>,
    pending_node_requests: Vec<PendingNodeRequest>,
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// The device is not authorized because the key was rejected.
    ///
    /// Interactive auth is impossible (control server doesn't supply a URL in this case).
    KeyRejected,
}

enum RegState {
    NotRegistered {
        pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    },
    AuthRequired(url::Url),
    Registered(HttpConn),
    AuthKeyRejected,
}

impl RegState {
    /// Update this to `new_state`, sending `value_for_pending` to any pending auth
    /// requests.
    fn update(&mut self, new_state: Self, value_for_pending: AuthResponse) {
        let old_state = core::mem::replace(self, new_state);

        if let RegState::NotRegistered {
            pending_auth_requests,
        } = old_state
        {
            for req in pending_auth_requests {
                req.send(value_for_pending.clone());
            }
        }
    }
}

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,

    /// File that remembers the netmap from the start of the last map stream, if any.
    pub(crate) netmap_cache: Option<PathBuf>,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("control");

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

#[derive(Clone)]
struct AuthRequired(url::Url);

struct RegisterResult(Result<HttpConn, RegistrationError>);

/// The netmap remembered from an earlier run, used until control answers.
struct CachedState(Vec<StateUpdate>);

const DIAL_RETRY_DELAY: Duration = Duration::from_secs(1);

/// How many netmap responses from the start of a map stream are remembered.
const REMEMBERED_RESPONSES: usize = 16;

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        if let Some(path) = &params.netmap_cache {
            match tokio::fs::read(path).await {
                Ok(bytes) => match cached_state(&bytes, &params.env.keys.node_keys.public) {
                    Some(updates) => drop(slf.tell(CachedState(updates)).await),
                    None => tracing::warn!("ignoring the remembered netmap"),
                },
                Err(e) => tracing::debug!(error = %e, "no remembered netmap"),
            }
        }

        Task::supervise_with(&slf, {
            let aref = slf.downgrade();
            let params = params.clone();

            move || {
                let aref = aref.clone();
                let params = params.clone();

                async move {
                    let client = loop {
                        let dial = DialNext {
                            url: params.config.server_url.clone(),
                        };

                        match params.env.ask::<DialerActor, _>(None, dial, true).await {
                            Ok(client) => break client,
                            Err(e) => {
                                tracing::error!(error = ?e, "dialing control server");
                                tokio::time::sleep(DIAL_RETRY_DELAY).await;
                            }
                        }
                    };

                    let mut followup = None;

                    loop {
                        let result = ts_control::register(
                            &params.config,
                            &params.config.server_url,
                            params.auth_key.as_deref(),
                            followup,
                            &params.env.keys,
                            &client,
                        )
                        .await;

                        if let Err(RegistrationError::MachineNotAuthorized(Some(u))) = result {
                            tracing::warn!(auth_url = %u, "machine not authorized");
                            followup = Some(u.clone());

                            let Some(aref) = aref.upgrade() else {
                                // if the control runner is dead, we should die shortly, no reason
                                // to keep running.
                                return;
                            };

                            if let Err(e) = aref.tell(AuthRequired(u)).await {
                                tracing::error!(error = %e, "failed to tell control runner required auth");
                            }

                            continue;
                        }

                        let Some(aref) = aref.upgrade() else {
                            return;
                        };
                        drop(aref.tell(RegisterResult(result.map(|_| client))).await);

                        break;
                    }
                }
            }
        })
        .restart_policy(RestartPolicy::Transient)
        .spawn()
        .await;

        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params
            .env
            .subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        Ok(Self {
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params,
            endpoints: Default::default(),
            opening: Default::default(),
            self_node: None,
            pending_node_requests: Default::default(),
        })
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv4.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv6.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        match &mut self.state {
            RegState::Registered(..) => ctx.reply(AuthResponse::Authorized),
            RegState::AuthRequired(u) => {
                ctx.reply(AuthResponse::InteractiveAuthRequired(u.clone()))
            }
            RegState::NotRegistered {
                pending_auth_requests,
            } => {
                let (deleg, replier) = ctx.reply_sender();
                if let Some(replier) = replier {
                    pending_auth_requests.push(replier);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
        }
    }
}

impl ControlRunner {
    /// Call `f` with a map request built from the current control actor state.
    ///
    /// `stream` dictates whether the request is built for a streaming netmap response or as a
    /// request to update to this node's fields in control.
    ///
    /// This takes a closure rather than returning the built request for lifetime reasons.
    async fn with_map_request<T>(
        &self,
        stream: bool,
        f: impl AsyncFnOnce(ts_control::MapRequest) -> T,
    ) -> T {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.params.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(self.endpoints.clone());

        if let Some(hostname) = self.params.config.hostname.as_deref() {
            mrb = mrb.hostname(hostname);
        }

        if let Some(id) = derp_latency::preferred_region(&self.params.env, KV_OWNER) {
            mrb = mrb.preferred_derp(id);
        }

        let store = self.params.env.kv_store();

        if !store.DerpLatency.is_empty() {
            mrb = store.DerpLatency.with_iter(KV_OWNER, |latencies| {
                mrb.derp_latencies(
                    latencies.map(|(id, latency)| (ts_netcheck::latency_map_key(*id), *latency)),
                )
            });
        }

        let client_name = self.params.config.format_client_name();

        let mut request = mrb.build();
        let host_info = request.host_info.get_or_insert_default();
        host_info.app = &client_name;
        host_info.ipn_version = ts_control::PKG_VERSION;

        f(request).await
    }

    async fn update_map_request(&self) {
        let RegState::Registered(conn) = &self.state else {
            tracing::debug!("attempt to update map request while not registered");
            return;
        };

        self.with_map_request(false, async |req| {
            send_map_request(
                req,
                &self.params.config.server_url.join("machine/map").unwrap(),
                conn,
            )
            .await
        })
        .await
        .unwrap();
    }
}

impl Message<AuthRequired> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        AuthRequired(auth_url): AuthRequired,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let RegState::NotRegistered {
            pending_auth_requests,
        } = core::mem::replace(&mut self.state, RegState::AuthRequired(auth_url.clone()))
        else {
            tracing::warn!("got duplicate authrequired message");
            return;
        };

        for req in pending_auth_requests.into_iter() {
            req.send(AuthResponse::InteractiveAuthRequired(auth_url.clone()));
        }
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(result = ?msg.0))]
    async fn handle(&mut self, msg: RegisterResult, ctx: &mut Context<Self, Self::Reply>) {
        if matches!(self.state, RegState::Registered(..)) {
            tracing::warn!("got register result after already in registered state");
            return;
        }

        let conn = match msg.0 {
            Ok(conn) => conn,
            Err(RegistrationError::MachineNotAuthorized(None)) => {
                tracing::error!("auth key rejected");
                self.state
                    .update(RegState::AuthKeyRejected, AuthResponse::KeyRejected);

                return;
            }
            Err(e) => {
                tracing::error!(error = %e, "unable to register with control server");
                ctx.stop();
                return;
            }
        };

        self.state
            .update(RegState::Registered(conn.clone()), AuthResponse::Authorized);

        let reader = self
            .with_map_request(true, async |req| {
                let map_url = self.params.config.server_url.join("machine/map").unwrap();

                send_map_request(req, &map_url, &conn).await
            })
            .await
            .unwrap();

        ctx.actor_ref()
            .attach_stream(map_stream_raw(reader).boxed(), (), ());
    }
}

impl Message<CachedState> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: CachedState, _ctx: &mut Context<Self, Self::Reply>) {
        if self.self_node.is_none() {
            tracing::debug!(
                responses = msg.0.len(),
                "starting from the remembered netmap"
            );

            for update in msg.0 {
                self.apply(Arc::new(update)).await;
            }
        }
    }
}

/// Which parts of a whole netmap a run of netmap responses has carried so far.
#[derive(Default)]
struct Parts {
    node: bool,
    derp: bool,
    peers: bool,
}

impl Parts {
    fn add(&mut self, update: &StateUpdate) {
        self.node |= update.node.is_some();
        self.derp |= update.derp.is_some();
        self.peers |= update.peer_update.is_some();
    }

    fn is_whole(&self) -> bool {
        self.node && self.derp && self.peers
    }
}

/// The netmap responses from the start of a map stream, in the form they are remembered in:
/// each one as on the wire, its length and then its JSON.
#[derive(Default)]
struct Opening {
    responses: usize,
    bytes: Vec<u8>,
    parts: Parts,
}

impl Opening {
    /// Take in the next netmap response of the stream, returning what to remember now if
    /// the response added to it and it makes up a whole netmap.
    fn add(&mut self, update: &StateUpdate, json: &[u8]) -> Option<&[u8]> {
        let changes_netmap = update.node.is_some()
            || update.derp.is_some()
            || update.peer_update.is_some()
            || update.packetfilter.is_some();

        if self.responses == REMEMBERED_RESPONSES || !changes_netmap {
            return None;
        }

        self.responses += 1;
        self.bytes
            .extend_from_slice(&(json.len() as u32).to_le_bytes());
        self.bytes.extend_from_slice(json);
        self.parts.add(update);

        self.parts.is_whole().then_some(&self.bytes)
    }
}

/// Turn the netmap responses remembered from an earlier run into the state to start from.
///
/// They are only used if together they make up a whole netmap for the node with `node_key`,
/// and without the parts that only made sense in the session they came from.
fn cached_state(mut bytes: &[u8], node_key: &NodePublicKey) -> Option<Vec<StateUpdate>> {
    let mut updates = Vec::new();
    let mut parts = Parts::default();

    while let Some((len, rest)) = bytes.split_first_chunk() {
        let (json, rest) = rest.split_at_checked(u32::from_le_bytes(*len) as usize)?;
        let mut update = parse_map_response(json)?;

        if let Some(node) = &update.node
            && node.node_key != *node_key
        {
            return None;
        }

        update.ping = None;
        update.dial_plan = None;
        update.pop_browser_url = None;

        parts.add(&update);
        updates.push(update);
        bytes = rest;
    }

    parts.is_whole().then_some(updates)
}

async fn remember(path: &Path, bytes: &[u8]) {
    let partial = path.with_extension("partial");

    let written = async {
        tokio::fs::write(&partial, bytes).await?;
        tokio::fs::rename(&partial, path).await
    };

    match written.await {
        Ok(()) => tracing::debug!(bytes = bytes.len(), "netmap remembered"),
        Err(e) => tracing::warn!(error = %e, "remembering the netmap"),
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

impl Message<StreamMessage<(StateUpdate, Vec<u8>), (), ()>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<(StateUpdate, Vec<u8>), (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (msg, json) = match msg {
            StreamMessage::Started(_) => {
                tracing::trace!("started listening to state updates");
                return;
            }

            StreamMessage::Next((msg, json)) => (Arc::new(msg), json),

            StreamMessage::Finished(_) => {
                tracing::error!("state update stream terminated");
                ctx.stop();
                return;
            }
        };

        tracing::debug!(
            bytes = json.len(),
            node = msg.node.is_some(),
            derp = msg.derp.is_some(),
            peers = ?msg.peer_update.as_ref().map(|peers| match peers {
                PeerUpdate::Full(nodes) => ("full", nodes.len()),
                PeerUpdate::Delta { upsert, .. } => ("delta", upsert.len()),
            }),
            filter = msg.packetfilter.is_some(),
            "netmap update"
        );

        if let RegState::Registered(conn) = &self.state {
            let _ = handle_ping(&msg, &self.params.config.server_url, conn).await;
        }

        if let Some(dial_plan) = &msg.dial_plan
            && self
                .params
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
                .unwrap()
        {
            tracing::trace!(new_dial_plan = ?dial_plan);
        }

        self.apply(msg.clone()).await;

        if let Some(path) = &self.params.netmap_cache
            && let Some(bytes) = self.opening.add(&msg, &json)
        {
            remember(path, bytes).await;
        }
    }
}

impl ControlRunner {
    /// Take a netmap update into this actor's state and pass it on to the rest of the runtime.
    async fn apply(&mut self, msg: Arc<StateUpdate>) {
        if let Some(node) = msg.node.as_ref() {
            self.self_node = Some(node.clone());
        }

        if let Some(derp_map) = &msg.derp {
            let mut txn = self.params.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            txn.commit().unwrap();
        }

        if let Err(e) = self.params.env.publish(msg).await {
            tracing::error!(error = %e, "publishing netmap update");
        }

        if let Some(node) = &self.self_node {
            for req in self.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => {
                        sender.send(Some(node.tailnet_address.ipv4.addr()));
                    }
                    PendingNodeRequest::Ipv6(sender) => {
                        sender.send(Some(node.tailnet_address.ipv6.addr()));
                    }
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, _ctx: &mut Context<Self, Self::Reply>) {
        if self.endpoints == msg.0.as_ref() {
            return;
        }

        self.endpoints = msg.0.to_vec();
        self.update_map_request().await;
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    self.update_map_request().await;
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, resubscribing");
                self.params
                    .env
                    .subscribe_store::<kv::DerpLatency>(ctx.actor_ref(), KV_OWNER);
            }
            _ => {}
        }
    }
}

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(&mut self, url: url::Url) -> Result<HttpConn, ts_control::Error> {
        self.dialer
            .full_connect_next(&url, &self.env.keys.machine_keys)
            .await
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}

#[cfg(test)]
mod test {
    use ts_keys::{NodeKeyPair, NodeState, PersistState};

    use super::*;

    /// What the control server sends is remembered as it arrives, and the next run, which
    /// cannot reach the control server, starts from it.
    #[tokio::test]
    async fn next_run_starts_from_what_control_sent() {
        let keys = PersistState::default();
        let cache = std::env::temp_dir().join(format!("netmap-test-{}", std::process::id()));
        let start = || {
            ControlRunner::spawn(Params {
                config: ts_control::Config {
                    server_url: "http://127.0.0.1:1".parse().unwrap(),
                    ..Default::default()
                },
                auth_key: None,
                env: Env::new(NodeState::from(&keys), None),
                netmap_cache: Some(cache.clone()),
            })
        };

        let sent: Vec<u8> = responses(&NodeState::from(&keys).node_keys.public)
            .iter()
            .flat_map(|json| [&(json.len() as u32).to_le_bytes(), json.as_bytes()].concat())
            .collect();

        let first = start();
        first.attach_stream(map_stream_raw(std::io::Cursor::new(sent)).boxed(), (), ());
        first.wait_for_shutdown().await;

        let address = tokio::time::timeout(Duration::from_secs(5), start().ask(Ipv4)).await;
        tokio::fs::remove_file(&cache).await.unwrap();

        assert_eq!(address.unwrap().unwrap(), "100.64.0.1".parse().ok());
    }

    /// A netmap that control sends in several responses is remembered once it is whole, and
    /// only the node it was sent to starts from it.
    #[test]
    fn netmap_in_several_responses_is_remembered() {
        let key = NodeKeyPair::random().public;

        let mut opening = Opening::default();
        let remembered: Vec<_> = responses(&key)
            .iter()
            .map(|json| {
                let update = parse_map_response(json.as_bytes()).unwrap();
                opening.add(&update, json.as_bytes()).map(<[u8]>::to_vec)
            })
            .collect();

        assert_eq!(
            remembered.iter().map(Option::is_some).collect::<Vec<_>>(),
            [false, false, true, true]
        );

        let whole = remembered[2].as_ref().unwrap();
        assert_eq!(cached_state(whole, &key).unwrap().len(), 2);
        assert_eq!(
            cached_state(remembered[3].as_ref().unwrap(), &key)
                .unwrap()
                .len(),
            3
        );
        assert!(cached_state(whole, &NodeKeyPair::random().public).is_none());
        assert!(cached_state(&whole[..whole.len() - 1], &key).is_none());
    }

    /// Netmap responses as a control server sends them at the start of a map stream, with the
    /// peers arriving as a change after the node itself.
    fn responses(key: &NodePublicKey) -> [String; 4] {
        [
            format!(
                r#"{{"Node":{{"ID":1,"StableID":"self","Name":"phone.example.ts.net.","Key":"{key}","Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]}},"DERPMap":{{"Regions":{{}}}}}}"#
            ),
            r#"{"KeepAlive":true}"#.to_owned(),
            format!(
                r#"{{"PeersChanged":[{{"ID":2,"StableID":"peer","Name":"pi.example.ts.net.","Key":"{}","Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"HomeDERP":8}}]}}"#,
                NodeKeyPair::random().public
            ),
            r#"{"OnlineChange":{"2":true}}"#.to_owned(),
        ]
    }
}
