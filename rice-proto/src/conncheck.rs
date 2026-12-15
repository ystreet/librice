// Copyright (C) 2020 Matthew Waters <matthew@centricular.com>
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connectivity check module for checking a set of candidates for an appropriate candidate pair to
//! transfer data with.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::ops::Range;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use stun_proto::auth::ShortTermAuth;

use crate::ALPHABET;
use crate::candidate::{Candidate, CandidatePair, CandidateType, TcpType, TransportType};
use crate::component::ComponentConnectionState;
use crate::gathering::GatheredCandidate;
use crate::rand::generate_random_ice_string;
use crate::stream::RestartStreamConfig;
use crate::tcp::{TcpBuffer, TcpPush};
use crate::turn::TurnClient;
use byteorder::{BigEndian, ByteOrder};
use rice_stun_types::attribute::{IceControlled, IceControlling, Priority, UseCandidate};
use stun_proto::Instant;
use stun_proto::agent::{StunAgent, StunAgentPollRet, StunError, Transmit};
use stun_proto::types::attribute::*;
use stun_proto::types::data::Data;
use stun_proto::types::message::*;
use turn_client_proto::api::{
    BindChannelError, Socket5Tuple, TransmitBuild, TurnEvent, TurnPollRet, TurnRecvRet,
};
use turn_client_proto::prelude::*;

use tracing::{debug, info, trace, warn};

static STUN_AGENT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Placeholder remote address for cases where a remote address is not applicable, e.g. a UDP
/// [`StunAgent`] which is shared between all remote peers.
const UNSPECIFIED_REMOTE_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct StunAgentId(usize);

impl core::ops::Deref for StunAgentId {
    type Target = usize;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl StunAgentId {
    fn generate() -> Self {
        let stun_agent_id = STUN_AGENT_COUNT.fetch_add(1, Ordering::SeqCst);
        Self(stun_agent_id)
    }
}

impl core::fmt::Display for StunAgentId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// ICE Credentials
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The username fragment.
    pub ufrag: String,
    /// The password.
    pub passwd: String,
}

impl From<Credentials> for ShortTermCredentials {
    fn from(cred: Credentials) -> Self {
        ShortTermCredentials::new(cred.passwd)
    }
}

impl Credentials {
    /// Constructs a new set of [`Credentials`]
    pub fn new(username: String, password: String) -> Self {
        // TODO: validate contents
        Self {
            ufrag: username,
            passwd: password,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SelectedTurn {
    transport: TransportType,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl SelectedTurn {
    pub fn transport(&self) -> TransportType {
        self.transport
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

/// A pair that has been selected for a component
#[derive(Debug, Clone)]
pub struct SelectedPair {
    candidate_pair: CandidatePair,
    local_stun_agent: StunAgentId,
    turn: Option<SelectedTurn>,
}

impl SelectedPair {
    /// Create a new [`SelectedPair`].  The pair and stun agent must be compatible.
    pub(crate) fn new(
        candidate_pair: CandidatePair,
        local_stun_agent: StunAgentId,
        turn: Option<SelectedTurn>,
    ) -> Self {
        Self {
            candidate_pair,
            local_stun_agent,
            turn,
        }
    }

    /// The pair for this [`SelectedPair`]
    pub fn candidate_pair(&self) -> &CandidatePair {
        &self.candidate_pair
    }

    /// Any TURN connection the local candidate must be connected through.
    pub fn local_turn(&self) -> Option<&SelectedTurn> {
        self.turn.as_ref()
    }

    /// The local STUN agent for this [`SelectedPair`]
    pub(crate) fn stun_agent_id(&self) -> StunAgentId {
        self.local_stun_agent
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRto {
    pub(crate) initial: Duration,
    pub(crate) max: Duration,
    pub(crate) retransmits: u32,
    pub(crate) final_retransmit_timeout: Duration,
}

impl RequestRto {
    pub fn from_parts(
        initial: Duration,
        max: Duration,
        retransmits: u32,
        final_retransmit_timeout: Duration,
    ) -> Self {
        Self {
            initial,
            max,
            retransmits,
            final_retransmit_timeout,
        }
    }
}

/// Return value when handling received data.
#[derive(Debug)]
pub struct HandleRecvReply<T: AsRef<[u8]> + core::fmt::Debug> {
    pub handled: bool,
    pub have_more_data: bool,
    pub data: Option<DataAndRange<T>>,
}

#[derive(Debug)]
enum IgnorableReason {
    WrongLocalUsername,
    WrongRemoteUsername,
    IntegrityFailure,
}

/// An error reply that can be ignored if another agent handles the STUN message.
///
/// Typically encountered when multiple agents are running using the same local socket in an
/// ICE-lite configuration.
#[derive(Debug)]
pub struct RecvIgnorable {
    reason: IgnorableReason,
    transaction_id: TransactionId,
    checklist_id: usize,
    agent_id: StunAgentId,
    to: SocketAddr,
    turn_id: Option<(StunAgentId, SocketAddr)>,
}

impl<T: AsRef<[u8]> + core::fmt::Debug> HandleRecvReply<T> {
    /// The data was actioned and resulted in a change of some state.
    ///
    /// `poll()` should be called again.
    pub fn handled(&self) -> bool {
        self.handled
    }
}

impl<T: AsRef<[u8]> + core::fmt::Debug> core::fmt::Display for HandleRecvReply<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HandleRecvReply {{")?;
        let mut need_comma = false;
        if self.handled {
            write!(f, "handled, ")?;
            need_comma = true;
        }
        if let Some(data) = self.data.as_ref() {
            if need_comma {
                write!(f, ", ")?;
            }
            write!(f, "{} bytes", data.as_ref().len())?;
        }
        write!(f, "}}")
    }
}

impl<T: AsRef<[u8]> + core::fmt::Debug> Default for HandleRecvReply<T> {
    fn default() -> Self {
        Self {
            handled: false,
            have_more_data: false,
            data: None,
        }
    }
}

#[derive(Debug)]
pub struct DataAndRange<T: AsRef<[u8]> + core::fmt::Debug> {
    data: T,
    range: Range<usize>,
}

impl<T: AsRef<[u8]> + core::fmt::Debug> AsRef<[u8]> for DataAndRange<T> {
    fn as_ref(&self) -> &[u8] {
        let range = self.range();
        &self.data.as_ref()[range.start..range.end]
    }
}

impl<T: AsRef<[u8]> + core::fmt::Debug> DataAndRange<T> {
    pub(crate) fn range(&self) -> &Range<usize> {
        &self.range
    }
}

/// Events that can be produced during the connectivity check process
#[derive(Debug)]
pub enum ConnCheckEvent {
    /// The state of a component has changed
    ComponentState(usize, ComponentConnectionState),
    /// A component has chosen a pair.  This pair should be used to send and receive data from.
    SelectedPair(usize, Box<SelectedPair>),
    /// An authenticated consent check response was received for a component.
    ConsentResponseReceived(usize, bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidatePairState {
    Waiting,
    InProgress,
    Succeeded,
    Failed,
    Frozen,
}

impl CandidatePairState {
    fn cmp_progression(&self, other: &Self) -> core::cmp::Ordering {
        if self == other {
            return core::cmp::Ordering::Equal;
        }
        match (self, other) {
            (Self::Failed, _) => core::cmp::Ordering::Less,
            (Self::Frozen, other) => {
                if *other == Self::Failed {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Less
                }
            }
            (Self::Waiting, other) => {
                if [Self::Failed, Self::Frozen].contains(other) {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Less
                }
            }
            (Self::InProgress, other) => {
                if [Self::Failed, Self::Frozen, Self::Waiting].contains(other) {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Less
                }
            }
            (Self::Succeeded, other) => {
                if [Self::Failed, Self::Frozen, Self::InProgress, Self::Waiting].contains(other) {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Less
                }
            }
        }
    }
}

impl core::fmt::Display for CandidatePairState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.pad(&alloc::format!("{self:?}"))
    }
}

static CONN_CHECK_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone)]
struct TcpConnCheck {
    agent: Option<StunAgentId>,
}

#[derive(Debug, Clone)]
enum ConnCheckVariant {
    Agent(StunAgentId),
    Tcp(TcpConnCheck),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Ord, PartialOrd, Hash)]
struct ConnCheckId(usize);

impl core::ops::Deref for ConnCheckId {
    type Target = usize;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ConnCheckId {
    fn generate() -> Self {
        let conncheck_id = CONN_CHECK_COUNT.fetch_add(1, Ordering::SeqCst);
        Self(conncheck_id)
    }
}

impl core::fmt::Display for ConnCheckId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug)]
struct ConnCheck {
    conncheck_id: ConnCheckId,
    checklist_id: usize,
    nominate: bool,
    pair: CandidatePair,
    variant: ConnCheckVariant,
    controlling: bool,
    state: CandidatePairState,
    stun_request: Option<TransactionId>,
    remote_credentials: Option<Credentials>,
}

impl ConnCheck {
    fn new(
        checklist_id: usize,
        pair: CandidatePair,
        agent: StunAgentId,
        nominate: bool,
        controlling: bool,
        remote_credentials: Option<Credentials>,
    ) -> Self {
        Self {
            conncheck_id: ConnCheckId::generate(),
            checklist_id,
            pair,
            state: CandidatePairState::Frozen,
            stun_request: None,
            variant: ConnCheckVariant::Agent(agent),
            nominate,
            controlling,
            remote_credentials,
        }
    }

    fn new_tcp(
        checklist_id: usize,
        pair: CandidatePair,
        nominate: bool,
        controlling: bool,
        remote_credentials: Option<Credentials>,
    ) -> Self {
        Self {
            conncheck_id: ConnCheckId::generate(),
            checklist_id,
            pair,
            state: CandidatePairState::Frozen,
            stun_request: None,
            variant: ConnCheckVariant::Tcp(TcpConnCheck { agent: None }),
            nominate,
            controlling,
            remote_credentials,
        }
    }

    fn agent_id(&self) -> Option<StunAgentId> {
        match &self.variant {
            ConnCheckVariant::Agent(agent) => Some(*agent),
            ConnCheckVariant::Tcp(tcp) => tcp.agent,
        }
    }

    fn state(&self) -> CandidatePairState {
        self.state
    }

    #[tracing::instrument(
        name = "set_check_state",
        level = "debug",
        skip(self, state),
        fields(
            ?self.conncheck_id,
        )
    )]
    fn set_state(&mut self, state: CandidatePairState) {
        // TODO: validate state change
        if self.state != state {
            debug!(old_state = ?self.state, new_state = ?state, "updating state");
            self.state = state;
        }
    }

    fn nominate(&self) -> bool {
        self.nominate
    }

    fn generate_stun_request(
        pair: &CandidatePair,
        nominate: bool,
        controlling: bool,
        tie_breaker: u64,
        local_credentials: Credentials,
        remote_credentials: Credentials,
    ) -> Result<MessageWriteVec, StunError> {
        generate_binding_request(
            pair.local.priority,
            nominate,
            controlling,
            tie_breaker,
            local_credentials,
            remote_credentials,
        )
    }
}

pub(crate) fn generate_binding_request(
    local_priority: u32,
    nominate: bool,
    controlling: bool,
    tie_breaker: u64,
    local_credentials: Credentials,
    remote_credentials: Credentials,
) -> Result<MessageWriteVec, StunError> {
    let username = remote_credentials.ufrag.clone() + ":" + &local_credentials.ufrag;

    // XXX: this needs to be the priority as if the candidate was peer-reflexive
    let mut msg = Message::builder_request(BINDING, MessageWriteVec::new());
    let priority = Priority::new(local_priority);

    msg.add_attribute(&priority)?;

    if controlling {
        msg.add_attribute(&IceControlling::new(tie_breaker))?;
    } else {
        msg.add_attribute(&IceControlled::new(tie_breaker))?;
    }

    if nominate {
        msg.add_attribute(&UseCandidate::new())?;
    }

    let username = Username::new(&username)?;

    msg.add_attribute(&username)?;
    msg.add_message_integrity(
        &MessageIntegrityCredentials::ShortTerm(remote_credentials.clone().into()),
        IntegrityAlgorithm::Sha1,
    )?;
    msg.add_fingerprint()?;

    Ok(msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CheckListState {
    Running,
    Completed,
    Failed,
}

static CONN_CHECK_LIST_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct CheckStunAgent {
    id: StunAgentId,
    agent: StunAgent,
    turn_id: Option<StunAgentId>,
}

#[derive(Debug, Default)]
struct CheckTurnClients {
    turn_clients: Vec<CheckTurnClient>,
    pending_delete_turn_clients: Vec<CheckTurnClient>,
    pending_turn_permissions: VecDeque<(StunAgentId, TransportType, IpAddr)>,
    pending_turn_tcp_connect: Vec<PendingTurnTcp>,
    pending_turn_bind_channel: VecDeque<PendingTurnBindChannel>,
}

impl CheckTurnClients {
    fn mut_turn_client_by_id(&mut self, id: StunAgentId) -> Option<&mut CheckTurnClient> {
        self.turn_clients
            .iter_mut()
            .chain(self.pending_delete_turn_clients.iter_mut())
            .find_map(|client| if id == client.id { Some(client) } else { None })
    }

    fn remove_turn_client_by_id(&mut self, id: StunAgentId) -> Option<CheckTurnClient> {
        if let Some(position) = self.turn_clients.iter().position(|client| id == client.id) {
            Some(self.turn_clients.remove(position))
        } else {
            None
        }
    }

    fn turn_client_by_allocated_address(
        &self,
        allocated_transport: TransportType,
        allocated_addr: SocketAddr,
    ) -> Option<(StunAgentId, &TurnClient)> {
        self.turn_clients.iter().find_map(|client| {
            if client
                .client
                .relayed_addresses()
                .any(|(client_relayed_transport, relayed)| {
                    // XXX: what about ipv4->6 (and reverse) translators between the turn
                    // server and the peer.
                    allocated_transport == client_relayed_transport && relayed == allocated_addr
                })
            {
                Some((client.id, &client.client))
            } else {
                None
            }
        })
    }

    fn mut_turn_client_by_allocated_address(
        &mut self,
        allocated_transport: TransportType,
        allocated_addr: SocketAddr,
    ) -> Option<(StunAgentId, &mut TurnClient)> {
        self.turn_clients
            .iter_mut()
            .chain(self.pending_delete_turn_clients.iter_mut())
            .find_map(|client| {
                if client
                    .client
                    .relayed_addresses()
                    .any(|(client_relayed_transport, relayed)| {
                        // XXX: what about ipv4->6 (and reverse) translators between the turn
                        // server and the peer.
                        allocated_transport == client_relayed_transport && relayed == allocated_addr
                    })
                {
                    Some((client.id, &mut client.client))
                } else {
                    None
                }
            })
    }

    fn find_turn_client_for_5tuple(
        &self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(StunAgentId, &TurnClient)> {
        self.turn_clients
            .iter()
            .chain(self.pending_delete_turn_clients.iter())
            .find_map(|client| {
                if client.client.transport() == transport
                    && client.client.remote_addr() == remote
                    && (client.client.local_addr() == local
                        || client.local_tcp_sockets.contains(&local))
                {
                    Some((client.id, &client.client))
                } else {
                    None
                }
            })
    }

    fn pair_has_turn_permission(&self, pair: &CandidatePair) -> bool {
        if pair.local.candidate_type == CandidateType::Relayed {
            let Some((_id, client)) = self.turn_client_by_allocated_address(
                pair.local.transport_type,
                pair.local.base_address,
            ) else {
                return false;
            };
            if client
                .permissions(pair.local.transport_type, pair.local.base_address)
                .all(|permission| permission != pair.remote.address.ip())
            {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Default)]
struct CheckStunAgents {
    agents: Vec<CheckStunAgent>,
}

impl CheckStunAgents {
    fn add_agent_for_5tuple(
        &mut self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
        turn_id: Option<StunAgentId>,
    ) -> (StunAgentId, usize) {
        let agent = new_agent(transport, local, remote);
        self.add_agent(agent, turn_id)
    }

    fn add_agent(
        &mut self,
        agent: StunAgent,
        turn_id: Option<StunAgentId>,
    ) -> (StunAgentId, usize) {
        let agent_id = StunAgentId::generate();
        trace!(
            "Adding STUN Agent with id {agent_id} for transport {}, remote:{:?}, local:{}, turn:{turn_id:?}",
            agent.transport(),
            agent.remote_addr(),
            agent.local_addr()
        );
        self.agents.push(CheckStunAgent {
            id: agent_id,
            agent,
            turn_id,
        });
        (agent_id, self.agents.len() - 1)
    }

    fn mut_agent_for_5tuple(
        &mut self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(StunAgentId, &mut StunAgent)> {
        self.agents.iter_mut().find_map(|a| {
            let matched = match transport {
                TransportType::Udp => {
                    a.agent.local_addr() == local && a.agent.transport() == TransportType::Udp
                }
                TransportType::Tcp => {
                    a.agent.local_addr() == local
                        && a.agent.transport() == TransportType::Tcp
                        && a.agent.remote_addr() == Some(remote)
                }
            };
            if matched {
                Some((a.id, &mut a.agent))
            } else {
                None
            }
        })
    }

    fn find_agent_for_5tuple(
        &self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(StunAgentId, &StunAgent)> {
        self.agents.iter().find_map(|a| {
            let matched = match transport {
                TransportType::Udp => {
                    a.agent.local_addr() == local && a.agent.transport() == TransportType::Udp
                }
                TransportType::Tcp => {
                    a.agent.local_addr() == local
                        && a.agent.transport() == TransportType::Tcp
                        && a.agent.remote_addr() == Some(remote)
                }
            };
            if matched {
                Some((a.id, &a.agent))
            } else {
                None
            }
        })
    }

    fn agent_by_id(&self, id: StunAgentId) -> Option<&StunAgent> {
        self.agents.iter().find_map(|agent| {
            if id == agent.id {
                Some(&agent.agent)
            } else {
                None
            }
        })
    }

    fn mut_agent_by_id(&mut self, id: StunAgentId) -> Option<&mut StunAgent> {
        self.agents.iter_mut().find_map(|agent| {
            if id == agent.id {
                Some(&mut agent.agent)
            } else {
                None
            }
        })
    }

    /// Find an existing [`StunAgent`] that can communicate with `remote` using `candidate`, or
    /// construct one.
    ///
    /// `remote` is only relevant for TCP where an agent is bound to a single connection and must
    /// always have a remote address configured.  UDP agents are shared between all remote peers.
    fn find_or_create_agent(
        &mut self,
        candidate: &Candidate,
        remote: SocketAddr,
        turn_id: Option<StunAgentId>,
    ) -> (StunAgentId, &StunAgent) {
        if let Some(agent_id) = self
            .agents
            .iter()
            .find(|a| {
                let a = &a.agent;
                a.transport() == candidate.transport_type
                    && a.local_addr() == candidate.base_address
                    && (candidate.transport_type != TransportType::Tcp
                        || a.remote_addr() == Some(remote))
            })
            .map(|a| a.id)
        {
            return (agent_id, self.agent_by_id(agent_id).unwrap());
        }
        let agent = new_agent(candidate.transport_type, candidate.base_address, remote);
        let (agent_id, agent_idx) = self.add_agent(agent, turn_id);
        (agent_id, &self.agents[agent_idx].agent)
    }

    fn remove_agent_by_id(&mut self, agent_id: StunAgentId) -> Option<StunAgent> {
        self.agents
            .iter()
            .position(|agent| agent_id == agent.id)
            .map(|idx| self.agents.remove(idx).agent)
    }

    fn cancel(&mut self, agent_id: StunAgentId, transaction_id: TransactionId) {
        debug!(?agent_id, "cancelling transaction {transaction_id}");
        let Some(agent) = self.mut_agent_by_id(agent_id) else {
            return;
        };
        let Some(mut request) = agent.mut_request_transaction(transaction_id) else {
            return;
        };
        request.cancel();
    }

    fn cancel_retransmissions(&mut self, agent_id: StunAgentId, transaction_id: TransactionId) {
        debug!(
            ?agent_id,
            "cancelling transaction {transaction_id} retransmissions"
        );
        let Some(agent) = self.mut_agent_by_id(agent_id) else {
            return;
        };
        let Some(mut request) = agent.mut_request_transaction(transaction_id) else {
            return;
        };
        request.cancel_retransmissions();
    }

    fn close(&mut self) {
        self.agents.clear();
    }
}

#[derive(Debug, Default)]
struct CheckPairs {
    triggered: VecDeque<ConnCheckId>,
    // TODO: move to BinaryHeap or similar
    pairs: VecDeque<ConnCheck>,
    previous_nominated_pairs: VecDeque<ConnCheck>,
    valid: Vec<ConnCheckId>,
    nominated: Vec<(ConnCheckId, CandidatePair)>,
    controlling: bool,
    ice_lite: bool,
}

impl CheckPairs {
    fn check_by_id(&self, id: ConnCheckId) -> Option<&ConnCheck> {
        self.pairs
            .iter()
            .chain(self.previous_nominated_pairs.iter())
            .find(|check| check.conncheck_id == id)
    }

    fn mut_check_by_id(&mut self, id: ConnCheckId) -> Option<&mut ConnCheck> {
        self.pairs.iter_mut().find(|check| check.conncheck_id == id)
    }

    fn mut_check_by_stun_transaction(
        &mut self,
        transaction_id: TransactionId,
    ) -> Option<&mut ConnCheck> {
        self.pairs.iter_mut().find_map(|check| {
            check
                .stun_request
                .filter(|&request| request == transaction_id)
                .map(|_request| check)
        })
    }

    fn set_remote_credentials(
        &mut self,
        credentials: Credentials,
        request_cancels: &mut Vec<(StunAgentId, TransactionId)>,
    ) {
        let credentials = Some(credentials);
        let new_pairs = self
            .pairs
            .drain(..)
            .map(|mut check| {
                if check.remote_credentials != credentials {
                    if let Some((agent_id, request_id)) =
                        check.agent_id().zip(check.stun_request.take())
                    {
                        request_cancels.push((agent_id, request_id));
                        let mut check = ConnCheck::new(
                            check.checklist_id,
                            check.pair.clone(),
                            agent_id,
                            check.nominate(),
                            check.controlling,
                            credentials.clone(),
                        );
                        if check.state != CandidatePairState::Frozen {
                            check.set_state(CandidatePairState::Waiting);
                        }
                        if let ConnCheckVariant::Tcp(ref mut tcp) = check.variant {
                            tcp.agent.take();
                        }
                        check
                    } else {
                        check.remote_credentials = credentials.clone();
                        check
                    }
                } else {
                    check.remote_credentials = credentials.clone();
                    check
                }
            })
            .collect::<VecDeque<_>>();
        self.pairs = new_pairs;
        // A check that is in progress without an outstanding STUN request can never make any
        // progress on its own as nothing will retransmit or time out.  Reset it to Waiting so
        // that it is retried with the new credentials.  TCP checks are excluded as they are
        // in progress while their connection is being established.
        for check in self.pairs.iter_mut() {
            if check.state == CandidatePairState::InProgress
                && check.stun_request.is_none()
                && matches!(check.variant, ConnCheckVariant::Agent(_))
            {
                debug!(
                    "resetting check {} without a request back to waiting",
                    check.conncheck_id
                );
                check.set_state(CandidatePairState::Waiting);
            }
        }
        self.sort_pairs();
    }

    #[tracing::instrument(
        level = "debug",
        skip(self, check),
        fields(
            self.checklist_id,
            check.conncheck_id
        )
    )]
    fn add_triggered(&mut self, check: &ConnCheck) {
        if self.ice_lite {
            return;
        }

        if let Some(idx) = self.triggered.iter().position(|&existing| {
            self.check_by_id(existing).is_some_and(|existing| {
                candidate_pair_is_same_connection(&existing.pair, &check.pair)
                    && existing.remote_credentials == check.remote_credentials
            })
        }) {
            let triggered = self.check_by_id(self.triggered[idx]).unwrap();
            // a nominating check trumps not nominating.  Otherwise, if the peers are delay sync,
            // then the non-nominating trigerred check may override the nomination process for a
            // long time and delay the connection process
            if check.nominate() && !triggered.nominate()
                || triggered.state() == CandidatePairState::Failed
            {
                let existing = self.triggered.remove(idx).unwrap();
                debug!("removing existing triggered {}", existing);
            } else {
                debug!("not adding duplicate triggered check");
                return;
            }
        }
        debug!("adding triggered check {}", check.conncheck_id);
        self.triggered.push_front(check.conncheck_id)
    }

    fn foundation_has_check_state(&self, foundation: &str, state: CandidatePairState) -> bool {
        self.pairs
            .iter()
            .any(|check| check.pair.foundation() == foundation && check.state() == state)
    }

    fn thawn_foundations(&mut self) -> Vec<String> {
        // XXX: cache this?
        let mut thawn_foundations = Vec::new();
        for check in self.pairs.iter() {
            if !thawn_foundations
                .iter()
                .any(|foundation| check.pair.foundation() == *foundation)
            {
                thawn_foundations.push(check.pair.foundation().clone());
            }
        }
        thawn_foundations
    }

    #[tracing::instrument(
        level = "trace",
        skip(self, pair),
        fields(
            ttype = ?pair.local.transport_type,
            local.base_address = ?pair.local.base_address,
            remote.address = ?pair.remote.address,
            local.ctype = ?pair.local.candidate_type,
            remote.ctype = ?pair.remote.candidate_type,
            foundation = %pair.foundation(),
        )
    )]
    fn matching_check_idx(&self, pair: &CandidatePair, nominate: Nominate) -> Option<usize> {
        let mut best_index = None;
        for (idx, potential) in self
            .pairs
            .iter()
            .enumerate()
            .filter(|(_idx, check)| check_is_equal(check, pair, nominate))
        {
            let best = best_index.get_or_insert(idx);
            if *best != idx {
                let best_check = &self.pairs[*best];
                trace!("comparing current best {best_check:?} with {potential:?}");
                if potential.nominate && !best_check.nominate {
                    trace!("better because of nomination");
                    *best = idx;
                    continue;
                }
                if potential.state.cmp_progression(&best_check.state).is_gt() {
                    trace!("better because of state");
                    *best = idx;
                    continue;
                }
            }
        }
        if let Some(idx) = best_index {
            trace!("found check {}", self.pairs[idx].conncheck_id);
            Some(idx)
        } else {
            trace!("could not find check");
            None
        }
    }

    fn take_matching_check(
        &mut self,
        pair: &CandidatePair,
        nominate: Nominate,
    ) -> Option<ConnCheck> {
        self.matching_check_idx(pair, nominate)
            .and_then(|idx| self.pairs.remove(idx))
    }

    fn matching_check(&self, pair: &CandidatePair, nominate: Nominate) -> Option<&ConnCheck> {
        self.matching_check_idx(pair, nominate)
            .map(|idx| &self.pairs[idx])
    }

    fn add_check_if_not_duplicate(&mut self, check: ConnCheck) -> bool {
        if let Some(idx) = self.pairs.iter().position(|existing| {
            candidate_pair_is_same_connection(&existing.pair, &check.pair)
                && existing.remote_credentials == check.remote_credentials
        }) {
            // a nominating check trumps not nominating.  Otherwise, if the peers are delay sync,
            // then the non-nominating trigerred check may override the nomination process for a
            // long time and delay the connection process
            if check.nominate() && !self.pairs[idx].nominate()
                || self.pairs[idx].state() == CandidatePairState::Failed
            {
                let existing = self.pairs.remove(idx).unwrap();
                debug!("removing existing check {:?}", existing);
            } else {
                debug!("not adding duplicate check");
                return false;
            }
        }

        self.add_check(check);
        true
    }

    fn add_check(&mut self, check: ConnCheck) {
        trace!("adding check {}", check.conncheck_id);

        let idx = self
            .pairs
            .binary_search_by(|existing| {
                existing
                    .pair
                    .priority(self.controlling)
                    .cmp(&check.pair.priority(self.controlling))
                    .reverse()
            })
            .unwrap_or_else(|x| x);
        self.pairs.insert(idx, check);
    }

    fn remove_check(&mut self, check_id: ConnCheckId) {
        self.pairs.retain(|check| check.conncheck_id != check_id);
        self.triggered.retain(|&needle| needle != check_id);
        self.valid.retain(|&needle| needle != check_id);
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn remove_valid(&mut self, pair: &CandidatePair) {
        let valid_to_remove = self
            .valid
            .iter()
            .filter(|&check_id| {
                let Some(check) = self.check_by_id(*check_id) else {
                    return true;
                };
                candidate_pair_is_same_connection(&check.pair, pair)
            })
            .cloned()
            .collect::<Vec<_>>();
        self.valid
            .retain(|check_id| !valid_to_remove.contains(check_id));
    }

    fn next_triggered(&mut self) -> Option<&mut ConnCheck> {
        // triggered checks referenced by these ids may be removed before the check has a chance to
        // start.  Simply remove them and continue processing.
        while let Some(check_id) = self.triggered.pop_back() {
            let Some(check) = self.check_by_id(check_id) else {
                continue;
            };
            // Don't trigger this check if there is already a STUN request in progress.
            // Can happen on remote input if the same check is triggered while the check is
            // sent to the peer.
            if check.stun_request.is_some() {
                continue;
            }
            // Without the remote credentials, no request can be constructed for this check yet.
            // Keep the check on the triggered queue (and in its current state) so that it is
            // retried once the remote credentials arrive.
            if check.remote_credentials.is_none() {
                trace!("triggered check {check_id} has no remote credentials yet");
                self.triggered.push_back(check_id);
                return None;
            }
            if let Some(check) = self.mut_check_by_id(check_id) {
                check.set_state(CandidatePairState::InProgress);
            }
            return self.mut_check_by_id(check_id);
        }
        None
    }

    #[cfg(test)]
    fn is_triggered(&self, needle: &CandidatePair) -> bool {
        trace!("triggered {:?}", self.triggered);
        self.triggered.iter().any(|&check_id| {
            self.check_by_id(check_id)
                .is_some_and(|check| needle == &check.pair)
        })
    }

    fn is_triggered_check(&self, check_id: ConnCheckId) -> bool {
        trace!("triggered {:?}", self.triggered);
        self.triggered.contains(&check_id)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn next_waiting(&mut self) -> Option<&mut ConnCheck> {
        self.pairs
            .iter_mut()
            // first look for any that are waiting
            // FIXME: should be highest priority pair: make the data structure give us that by
            // default
            .filter_map(|check| {
                if check.state == CandidatePairState::Waiting {
                    if check.remote_credentials.is_some() {
                        check.set_state(CandidatePairState::InProgress);
                    }
                    Some(check)
                } else {
                    None
                }
            })
            .next()
    }

    fn foundations(&self) -> BTreeSet<String> {
        let mut foundations = BTreeSet::new();
        let _: Vec<_> = self
            .pairs
            .iter()
            .inspect(|check| {
                foundations.insert(check.pair.foundation());
            })
            .collect();
        foundations
    }

    fn any_check_with_agent(&self, check_agent_id: StunAgentId) -> bool {
        self.pairs
            .iter()
            .chain(self.previous_nominated_pairs.iter())
            .any(|pair| {
                if let ConnCheckVariant::Agent(agent_id) = pair.variant {
                    agent_id == check_agent_id
                } else {
                    false
                }
            })
    }

    fn any_check_has_turn_allocated_address(&self, base_addr: SocketAddr) -> bool {
        self.pairs.iter().any(|pair| {
            pair.pair.local.candidate_type == CandidateType::Relayed
                && pair.pair.local.base_address == base_addr
        })
    }

    fn turn_permission_create_failed(&mut self, transport: TransportType, peer_addr: IpAddr) {
        for check in self.pairs.iter_mut() {
            if check.pair.local.candidate_type != CandidateType::Relayed
                || check.pair.remote.address.ip() != peer_addr
                || check.pair.local.transport_type != transport
            {
                continue;
            }
            check.set_state(CandidatePairState::Failed);
        }
    }

    fn turn_tcp_connect_failed(&mut self, peer_addr: SocketAddr) {
        self.pairs
            .retain(|check| check.pair.remote.address != peer_addr);
    }

    fn take_previously_nominated(&mut self, component_id: usize, to_remove: &mut Vec<ConnCheck>) {
        let mut i = 0;
        while i < self.previous_nominated_pairs.len() {
            let check = &self.previous_nominated_pairs[i];
            if check.pair.local.component_id != component_id {
                i += 1;
                continue;
            }
            let check = self
                .previous_nominated_pairs
                .swap_remove_back(i)
                .expect("Index out of bounds?!");
            to_remove.push(check);
        }
    }

    fn prune_checks_with<F: FnMut(&ConnCheck) -> bool>(
        &mut self,
        mut precondition: F,
    ) -> Vec<ConnCheck> {
        let mut i = 0;
        let mut ret = Vec::new();
        while let Some(check) = self.pairs.get(i) {
            if precondition(check) {
                ret.push(self.pairs.remove(i).unwrap());
            } else {
                i += 1;
            }
        }
        ret
    }

    fn sort_pairs(&mut self) {
        self.pairs.make_contiguous().sort_by(|a, b| {
            a.pair
                .priority(self.controlling)
                .cmp(&b.pair.priority(self.controlling))
                .reverse()
        })
    }

    fn set_controlling(&mut self, controlling: bool) {
        self.controlling = controlling;
        // changing the controlling (and therefore priority) requires resorting
        self.sort_pairs();
    }

    fn close(&mut self) {
        self.pairs.clear();
        self.valid.clear();
        self.nominated.clear();
    }

    fn best_valid_pair(&self, component_id: usize) -> Option<(&CandidatePair, StunAgentId)> {
        self.nominated
            .iter()
            .map(|(nominate_id, _pair)| nominate_id)
            .chain(self.valid.iter())
            .filter_map(|&valid_id| self.check_by_id(valid_id))
            .filter(|check| check.pair.local.component_id == component_id)
            .max_by_key(|check| check.pair.priority(self.controlling))
            .map(|check| (&check.pair, check.agent_id().unwrap()))
    }

    fn restart(&mut self) -> Vec<ConnCheck> {
        let mut nominated = Vec::new();
        core::mem::swap(&mut self.nominated, &mut nominated);
        let mut remove_pairs = Vec::new();
        let mut keep_pairs = VecDeque::new();
        self.pairs.drain(..).for_each(|check| {
            if nominated
                .iter()
                .find(|(nominated_id, _nominated_pair)| check.conncheck_id == *nominated_id)
                .is_some()
            {
                trace!("keeping check with id {}", check.conncheck_id);
                keep_pairs.push_front(check);
            } else {
                remove_pairs.push(check);
            }
        });
        self.valid.clear();
        self.previous_nominated_pairs = keep_pairs;
        remove_pairs
    }
}

/// A connectivity from a previous generation that is kept alive until grace period expires
/// (RFC 8445 Section 8.3.1)
#[derive(Debug)]
struct StaleChecks {
    checks: Vec<ConnCheck>,
    remove_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct StaleGeneration {
    generations: Vec<StaleChecks>,
}

impl StaleGeneration {
    fn defer_candidate_removal(&mut self, checks: Vec<ConnCheck>) {
        if !checks.is_empty() {
            for check in checks.iter() {
                trace!("check {} is now in defered removal", check.conncheck_id);
            }
            self.generations.push(StaleChecks {
                checks,
                remove_at: None,
            });
        }
    }

    fn start_timer(&mut self, now: Instant) {
        for stale in self.generations.iter_mut() {
            if stale.remove_at.is_none() {
                stale.remove_at = Some(now + SOCKET_GRACE_PERIOD);
            }
        }
    }

    fn take_expired(&mut self, now: Instant) -> Vec<ConnCheck> {
        let mut expired = Vec::new();
        let mut i = 0;
        while i < self.generations.len() {
            if let Some(remove_at) = self.generations[i].remove_at
                && now >= remove_at
            {
                let stale = &self.generations[i];
                for check in stale.checks.iter() {
                    trace!(
                        "check {} has expired and will be cleared",
                        check.conncheck_id
                    );
                }
                expired.extend(self.generations.swap_remove(i).checks);
            } else {
                i += 1;
            }
        }
        expired
    }
}

/// A list of connectivity checks for an ICE stream
#[derive(Debug)]
pub struct ConnCheckList {
    checklist_id: usize,
    state: CheckListState,
    component_ids: Vec<(usize, ComponentConnectionState)>,
    local_credentials: Credentials,
    remote_credentials: Option<Credentials>,
    local_candidates: Vec<ConnCheckLocalCandidate>,
    remote_candidates: Vec<Candidate>,
    // candidates that arrived after an end-of-remote-candidates
    pending_restart_remote_candidates: Vec<Candidate>,
    // previous generation's candidates kept until each candidate's own grace period
    // elapses;  the grace period begins when the restarted checklist completes with a
    // new selected pair (RFC 8445 §8.3.1)
    stale_generation: StaleGeneration,
    pairs: CheckPairs,
    controlling: bool,
    trickle_ice: bool,
    ice_lite: bool,
    local_end_of_candidates: bool,
    remote_end_of_candidates: bool,
    // until when the peer may connect to a local passive TCP candidate when nothing else is left
    passive_tcp_deadline: Option<Instant>,
    events: VecDeque<ConnCheckEvent>,
    agents: CheckStunAgents,
    stun_auth_local: ShortTermAuth,
    stun_auth_remote: ShortTermAuth,
    turn: CheckTurnClients,
    tcp_buffers: BTreeMap<(SocketAddr, SocketAddr), TcpBuffer>,
    pending_recv: VecDeque<PendingRecv>,
}

#[derive(Debug)]
struct CheckTurnClient {
    id: StunAgentId,
    client: TurnClient,
    component_id: usize,
    local_tcp_sockets: Vec<SocketAddr>,
}

#[derive(Debug)]
struct PendingTurnTcp {
    turn_id: StunAgentId,
    conncheck_id: ConnCheckId,
    relayed_addr: SocketAddr,
    turn_addr: SocketAddr,
    peer_addr: SocketAddr,
    turn_connect_id: Option<u32>,
    allocated: bool,
}

#[derive(Debug)]
struct PendingTurnBindChannel {
    turn_id: StunAgentId,
    transport: TransportType,
    peer_addr: SocketAddr,
}

fn candidate_is_same_connection(a: &Candidate, b: &Candidate) -> bool {
    if a.component_id != b.component_id {
        return false;
    }
    if a.transport_type != b.transport_type {
        return false;
    }
    if a.base_address != b.base_address {
        return false;
    }
    if a.address != b.address {
        return false;
    }
    // TODO: active vs passive vs simultaneous open
    if a.tcp_type != b.tcp_type {
        return false;
    }
    // XXX: extensions?
    true
}

fn candidate_pair_is_same_connection(a: &CandidatePair, b: &CandidatePair) -> bool {
    if !candidate_is_same_connection(&a.local, &b.local) {
        return false;
    }
    if !candidate_is_same_connection(&a.remote, &b.remote) {
        return false;
    }
    true
}

fn check_is_equal(check: &ConnCheck, pair: &CandidatePair, nominate: Nominate) -> bool {
    candidate_is_same_connection(&check.pair.local, &pair.local)
        && candidate_is_same_connection(&check.pair.remote, &pair.remote)
        && nominate.eq(&check.nominate)
}

#[derive(Debug)]
enum LocalCandidateVariant {
    Agent(StunAgentId),
    TcpListener,
    TcpActive,
}

#[derive(Debug)]
struct ConnCheckLocalCandidate {
    candidate: Candidate,
    variant: LocalCandidateVariant,
}

fn response_add_credentials<O, B: MessageWrite<Output = O>>(
    response: B,
    auth: &mut ShortTermAuth,
) -> Result<B, StunError> {
    let mut response = auth.sign_outgoing_message(response).unwrap();
    response.add_fingerprint()?;
    Ok(response)
}
fn binding_success_response(
    msg: &Message<'_>,
    from: SocketAddr,
    auth: &mut ShortTermAuth,
) -> MessageWriteVec {
    let mut response = Message::builder_success(msg, MessageWriteVec::new());
    let xor_addr = XorMappedAddress::new(from, msg.transaction_id());
    response.add_attribute(&xor_addr).unwrap();
    response_add_credentials(response, auth).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Nominate {
    True,
    False,
    DontCare,
}

impl PartialEq<Nominate> for Nominate {
    fn eq(&self, other: &Nominate) -> bool {
        matches!(self, &Nominate::DontCare)
            || matches!(other, &Nominate::DontCare)
            || (matches!(self, Nominate::True) && matches!(other, Nominate::True))
            || (matches!(self, Nominate::False) && matches!(other, Nominate::False))
    }
}
impl PartialEq<bool> for Nominate {
    fn eq(&self, other: &bool) -> bool {
        matches!(self, Nominate::DontCare)
            || (*other && self.eq(&Nominate::True))
            || (!*other && self.eq(&Nominate::False))
    }
}

fn generate_random_credentials() -> Credentials {
    let user = generate_random_ice_string(ALPHABET.as_bytes(), 4);
    let pass = generate_random_ice_string(ALPHABET.as_bytes(), 22);
    Credentials::new(user, pass)
}

impl ConnCheckList {
    fn new(checklist_id: usize, controlling: bool, trickle_ice: bool, ice_lite: bool) -> Self {
        let local_credentials = generate_random_credentials();
        let mut stun_auth_local = ShortTermAuth::new();
        stun_auth_local.set_credentials(local_credentials.clone().into(), IntegrityAlgorithm::Sha1);
        let stun_auth_remote = ShortTermAuth::new();
        Self {
            checklist_id,
            state: CheckListState::Running,
            component_ids: Vec::new(),
            local_credentials,
            remote_credentials: None,
            local_candidates: Vec::new(),
            remote_candidates: Vec::new(),
            pending_restart_remote_candidates: Vec::new(),
            stale_generation: StaleGeneration::default(),
            pairs: CheckPairs::default(),
            controlling,
            trickle_ice,
            ice_lite,
            local_end_of_candidates: false,
            remote_end_of_candidates: false,
            passive_tcp_deadline: None,
            events: VecDeque::new(),
            agents: CheckStunAgents::default(),
            stun_auth_local,
            stun_auth_remote,
            turn: CheckTurnClients::default(),
            tcp_buffers: BTreeMap::default(),
            pending_recv: VecDeque::new(),
        }
    }

    fn state(&self) -> CheckListState {
        self.state
    }

    /// Set the local [`Credentials`] for this checklist
    pub fn set_local_credentials(&mut self, credentials: Credentials) {
        trace!(
            "changing local credentials from {:?} to {credentials:?}",
            self.local_credentials
        );
        self.stun_auth_local
            .set_credentials(credentials.clone().into(), IntegrityAlgorithm::Sha1);
        self.local_credentials = credentials;
    }

    pub fn local_credentials(&self) -> &Credentials {
        &self.local_credentials
    }

    /// Set the remote [`Credentials`] for this checklist
    pub fn set_remote_credentials(&mut self, credentials: Credentials) {
        trace!(
            "changing remote credentials from {:?} to {credentials:?}",
            self.remote_credentials
        );
        self.stun_auth_remote
            .set_credentials(credentials.clone().into(), IntegrityAlgorithm::Sha1);

        // If we already have checks that are using old or outdated credentials, replace them with
        // new checks that use the new remote credentials

        let mut request_cancels = Vec::new();
        self.pairs
            .set_remote_credentials(credentials.clone(), &mut request_cancels);

        for (agent_id, request_id) in request_cancels {
            let Some(agent) = self.agents.mut_agent_by_id(agent_id) else {
                continue;
            };
            let Some(mut request) = agent.mut_request_transaction(request_id) else {
                continue;
            };
            request.cancel();
        }
        self.remote_credentials = Some(credentials);
    }

    pub fn remote_credentials(&self) -> Option<&Credentials> {
        self.remote_credentials.as_ref()
    }

    /// Add a component id to this checklist
    pub fn add_component(&mut self, component_id: usize) {
        if self
            .component_ids
            .iter()
            .any(|(cid, _state)| component_id == *cid)
        {
            panic!("Component with ID {component_id} already exists in checklist!");
        };
        self.component_ids
            .push((component_id, ComponentConnectionState::New));
    }

    fn poll_event(&mut self) -> Option<ConnCheckEvent> {
        self.events.pop_back()
    }

    pub(crate) fn poll_recv(&mut self) -> Option<PendingRecv> {
        self.pending_recv.pop_front()
    }

    /// Add a local candidate to this checklist.
    ///
    /// Should call the `poll` loop at the next earliest opportunity.
    ///
    /// # Panics
    ///
    /// - end_of_local_candidates() has already been called
    /// - add_component() for the candidate has not been called
    #[tracing::instrument(
        level = "info"
        skip(self, gathered),
        fields(
            checklist_id = self.checklist_id,
            candidate = ?gathered.candidate,
        )
    )]
    pub fn add_local_gathered_candidate(&mut self, gathered: GatheredCandidate) -> bool {
        let candidate_type = gathered.candidate.candidate_type;
        let turn_id = if candidate_type == CandidateType::Relayed {
            Some(StunAgentId::generate())
        } else {
            None
        };
        let component_id = gathered.candidate.component_id;
        if !self.add_local_candidate_internal(gathered.candidate, turn_id) {
            return false;
        }
        if candidate_type == CandidateType::Relayed {
            let client = gathered.turn_agent.unwrap();
            self.turn.turn_clients.push(CheckTurnClient {
                id: turn_id.unwrap(),
                client: *client,
                component_id,
                local_tcp_sockets: Default::default(),
            });
        }
        self.generate_checks();
        true
    }

    /// Add a local candidate to this checklist.
    ///
    /// Should call the `poll` loop at the next earliest opportunity.
    ///
    /// # Panics
    ///
    /// - end_of_local_candidates() has already been called
    /// - add_component() for the candidate has not been called
    #[tracing::instrument(
        level = "info"
        skip(self),
        fields(
            checklist_id = self.checklist_id,
        )
    )]
    pub fn add_local_candidate(&mut self, local: Candidate) -> bool {
        if self.add_local_candidate_internal(local, None) {
            self.generate_checks();
            true
        } else {
            false
        }
    }

    fn add_local_candidate_internal(
        &mut self,
        local: Candidate,
        turn_id: Option<StunAgentId>,
    ) -> bool {
        if self.local_end_of_candidates {
            panic!("Attempt made to add a local candidate after end-of-candidate received");
        }
        let existing = self
            .component_ids
            .iter()
            .find(|(id, _state)| id == &local.component_id);
        if existing.is_none() {
            panic!("Attempt made to add a local candidate without a corresponding add_component()");
        }

        if self.ice_lite && local.candidate_type != CandidateType::Host {
            info!(
                "Using ICE-lite, not adding local candidate with type {}",
                local.candidate_type
            );
            return false;
        }

        if let Some(idx) = self
            .local_candidates
            .iter()
            .position(|c| local.redundant_with(&c.candidate))
        {
            let other = &self.local_candidates[idx].candidate;
            if self.trickle_ice || other.priority >= local.priority {
                debug!("not adding redundant candidate");
                return false;
            } else if !self.trickle_ice {
                let removed = self.local_candidates.swap_remove(idx);
                debug!(
                    "removing already existing redundant candidate {:?}",
                    removed.candidate
                );
                // FIXME: this may remove in flight checks
                self.pairs
                    .pairs
                    .retain(|pair| pair.pair.local != removed.candidate);
                // TODO: signal potential socket/agent removal?
            }
        }

        info!("adding");

        match local.transport_type {
            TransportType::Udp => {
                let (agent_id, _) =
                    self.agents
                        .find_or_create_agent(&local, UNSPECIFIED_REMOTE_ADDR, turn_id);
                self.local_candidates.push(ConnCheckLocalCandidate {
                    candidate: local,
                    variant: LocalCandidateVariant::Agent(agent_id),
                });
            }
            TransportType::Tcp => {
                let tcp_type = local.tcp_type.unwrap();
                if matches!(tcp_type, TcpType::Passive) {
                    self.local_candidates.push(ConnCheckLocalCandidate {
                        candidate: local,
                        variant: LocalCandidateVariant::TcpListener,
                    });
                } else {
                    self.local_candidates.push(ConnCheckLocalCandidate {
                        candidate: local,
                        variant: LocalCandidateVariant::TcpActive,
                    });
                }
            }
        }
        true
    }

    /// Signal to the checklist that no more local candidates will be provided.
    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(
            checklist_id = self.checklist_id,
        )
    )]
    pub fn end_of_local_candidates(&mut self) {
        info!("end of local candidates");
        self.local_end_of_candidates = true;
        if self.remote_end_of_candidates {
            self.check_for_failure(None);
        }
        self.dump_check_state();
    }

    /// Signal to the checklist that no more remote candidates will be provided
    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(
            checklist_id = self.checklist_id,
        )
    )]
    pub fn end_of_remote_candidates(&mut self) {
        info!("end of remote candidates");
        self.remote_end_of_candidates = true;
        if self.local_end_of_candidates {
            self.check_for_failure(None);
        }
        self.dump_check_state();
    }

    /// Add a remote candidate to the checklist
    pub fn add_remote_candidate(&mut self, remote: Candidate) {
        if remote.candidate_type != CandidateType::PeerReflexive && self.remote_end_of_candidates {
            info!("Adding pending remote candidate for ICE restart {remote:?}");
            self.pending_restart_remote_candidates.push(remote);
            return;
        }
        info!("Adding remote candidate {remote:?}");
        if !self
            .component_ids
            .iter()
            .any(|(cid, _state)| cid == &remote.component_id)
        {
            self.component_ids
                .push((remote.component_id, ComponentConnectionState::New));
        }
        self.remote_candidates.push(remote);
        self.generate_checks();
        self.dump_check_state();
    }

    /// The list of local candidates currently configured for this checklist
    pub fn local_candidates(&self) -> impl Iterator<Item = &'_ Candidate> + '_ {
        self.local_candidates.iter().map(|local| &local.candidate)
    }

    /// The list of remote candidates currently configured for this checklist
    pub fn remote_candidates(&self) -> &[Candidate] {
        &self.remote_candidates
    }

    #[tracing::instrument(
        name = "set_checklist_state",
        level = "debug",
        skip(self),
        fields(
            self.checklist_id,
        )
    )]
    fn set_state(&mut self, state: CheckListState) {
        if self.state != state {
            trace!(old_state = ?self.state, new_state = ?state, "changing state");
            self.state = state;
        }
    }

    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(
            self.checklist_id
        )
    )]
    fn find_remote_candidate(
        &self,
        component_id: usize,
        ttype: TransportType,
        addr: SocketAddr,
    ) -> Option<Candidate> {
        self.remote_candidates
            .iter()
            .find(|&remote| {
                remote.component_id == component_id
                    && remote.transport_type == ttype
                    && remote.address == addr
            })
            .cloned()
    }

    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(
            checklist_id = self.checklist_id
        )
    )]
    fn generate_checks(&mut self) {
        if self.ice_lite {
            return;
        };
        let mut checks = Vec::new();
        // Trickle ICE mandates that we only check redundancy with Frozen or Waiting pairs.  This
        // is compatible with non-trickle-ICE as checks start off in the frozen state until the
        // initial thaw.
        let mut pairs: Vec<_> = self
            .pairs
            .pairs
            .iter()
            .filter_map(|check| {
                if matches!(
                    check.state(),
                    CandidatePairState::Waiting | CandidatePairState::Frozen
                ) {
                    Some(check.pair.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut redundant_pairs = Vec::new();
        let mut turn_checks = Vec::new();

        for local in self.local_candidates.iter() {
            let turn_client_id = {
                trace!("turn clients: {:?}", self.turn.turn_clients);
                let turn_client_id = self
                    .turn
                    .turn_client_by_allocated_address(
                        local.candidate.transport_type,
                        local.candidate.base_address,
                    )
                    .map(|(id, _client)| id);
                if local.candidate.candidate_type == CandidateType::Relayed
                    && turn_client_id.is_none()
                {
                    warn!("No configured TURN client for candidate: {local:?}, ignoring");
                    continue;
                }
                turn_client_id
            };
            for remote in self.remote_candidates.iter() {
                if candidate_can_pair_with(&local.candidate, remote) {
                    let pair = CandidatePair::new(local.candidate.clone(), remote.clone());
                    let component_id = self
                        .component_ids
                        .iter()
                        .find(|(id, _state)| id == &local.candidate.component_id)
                        .unwrap_or_else(|| {
                            panic!(
                                "No component {} for local candidate",
                                local.candidate.component_id
                            )
                        });

                    if let Some(redundant_pair) = pair.redundant_with(pairs.iter()) {
                        if redundant_pair.remote.candidate_type == CandidateType::PeerReflexive {
                            match local.variant {
                                LocalCandidateVariant::Agent(ref agent_id) => {
                                    redundant_pairs.push((
                                        redundant_pair.clone(),
                                        pair,
                                        *agent_id,
                                        component_id,
                                    ));
                                }
                                LocalCandidateVariant::TcpActive
                                | LocalCandidateVariant::TcpListener => {}
                            }
                        } else {
                            //trace!("not adding redundant pair {:?}", pair);
                        }
                    } else {
                        if let Some(turn_client_id) = turn_client_id {
                            turn_checks.push((turn_client_id, pair.clone()));
                        }
                        trace!("constructed pair: {pair:?}");
                        pairs.push(pair.clone());
                        match local.variant {
                            LocalCandidateVariant::Agent(ref agent_id) => {
                                checks.push(ConnCheck::new(
                                    self.checklist_id,
                                    pair.clone(),
                                    *agent_id,
                                    false,
                                    self.controlling,
                                    self.remote_credentials.clone(),
                                ));
                            }
                            LocalCandidateVariant::TcpActive => {
                                checks.push(ConnCheck::new_tcp(
                                    self.checklist_id,
                                    pair.clone(),
                                    false,
                                    self.controlling,
                                    self.remote_credentials.clone(),
                                ));
                            }
                            LocalCandidateVariant::TcpListener => (), // FIXME need something here?
                        }
                        //debug!("generated pair {:?}", pair);
                    }
                }
            }
        }
        /*
        for (peer_reflexive_pair, pair, local, component) in redundant_pairs {
            // try to replace the existing check with a non-peer reflexive version
            if let Some(check) = self.take_matching_check(&peer_reflexive_pair) {
                if !matches!(check.state(), CandidatePairState::InProgress) {
                    check.cancel();
                    match local {
                        LocalCandidateVariant::StunAgent(agent) => checks.push(Arc::new(ConnCheck::new(pair, agent.stun_agent, false))),
                        LocalCandidateVariant::TcpListen(_tcp) => checks.push(Arc::new(ConnCheck::new_tcp(pair, false, weak_inner.clone(), component))),
                        LocalCandidateVariant::TcpActive => (),
                    }
                } else {
                    self.add_check_if_not_duplicate(check);
                }
            }
        }*/

        for (turn_id, pair) in turn_checks {
            debug!(
                "Adding turn permission for {} using TURN allocation {} {}",
                pair.remote.address, pair.local.transport_type, pair.local.base_address
            );
            self.turn.pending_turn_permissions.push_front((
                turn_id,
                pair.local.transport_type,
                pair.remote.address.ip(),
            ));
        }

        let mut thawn_foundations = if self.trickle_ice {
            self.pairs.thawn_foundations()
        } else {
            Vec::new()
        };
        for mut check in checks {
            if self.trickle_ice {
                // for the trickle-ICE case, if the foundation does not already have a waiting check,
                // then we use this check as the first waiting check
                // RFC 8838 Section 12 Rule 1, 2, and 3
                if !thawn_foundations
                    .iter()
                    .any(|foundation| check.pair.foundation() == *foundation)
                    && self.turn.pair_has_turn_permission(&check.pair)
                {
                    check.set_state(CandidatePairState::Waiting);
                    thawn_foundations.push(check.pair.foundation());
                } else if self.pairs.foundation_has_check_state(
                    &check.pair.foundation(),
                    CandidatePairState::Succeeded,
                ) {
                    check.set_state(CandidatePairState::Waiting);
                }
            }
            self.pairs.add_check_if_not_duplicate(check);
        }
    }

    fn set_controlling(&mut self, controlling: bool) {
        self.controlling = controlling;
        self.pairs.set_controlling(controlling);
    }

    #[tracing::instrument(
        level = "debug",
        skip(self),
        fields(checklist.id = self.checklist_id)
    )]
    fn check_for_failure(&mut self, now: Option<Instant>) {
        if self.ice_lite || self.state == CheckListState::Completed {
            return;
        }
        if self.local_end_of_candidates && self.remote_end_of_candidates {
            debug!("all candidates have arrived");
            let mut any_not_failed = false;
            for (component_id, state) in self.component_ids.iter_mut() {
                if self.pairs.pairs.iter().any(|check| {
                    check.pair.local.component_id == *component_id
                        && check.state() != CandidatePairState::Failed
                }) {
                    any_not_failed = true;
                    trace!("component {component_id} has any non-failed check");
                } else if self.local_candidates.iter().any(|local| {
                    // no checks are generated for passive TCP candidates, the peer has to connect
                    matches!(local.variant, LocalCandidateVariant::TcpListener)
                        && local.candidate.component_id == *component_id
                        && self
                            .remote_candidates
                            .iter()
                            .any(|remote| candidate_can_pair_with(&local.candidate, remote))
                }) && now.is_none_or(|now| {
                    now < *self
                        .passive_tcp_deadline
                        .get_or_insert(now + PASSIVE_TCP_CHECK_TIMEOUT)
                }) {
                    any_not_failed = true;
                    trace!("component {component_id} is waiting for an incoming TCP connection");
                } else if *state != ComponentConnectionState::Failed {
                    *state = ComponentConnectionState::Failed;
                    self.events.push_front(ConnCheckEvent::ComponentState(
                        *component_id,
                        ComponentConnectionState::Failed,
                    ));
                }
            }
            if !any_not_failed {
                self.set_state(CheckListState::Failed);
            }
        }
    }

    #[tracing::instrument(level = "trace", skip(self))]
    fn dump_check_state(&self) {
        let mut s = alloc::format!("checklist {}", self.checklist_id);
        for pair in self.pairs.pairs.iter() {
            use core::fmt::Write as _;
            let _ = write!(
                &mut s,
                "\nID:{id} foundation:{foundation} state:{state} nom:{nominate} con:{controlling} priority:{local_pri},{remote_pri} trans:{transport} local:{local_cand_type} {local_addr} remote:{remote_cand_type} {remote_addr}",
                id = format_args!("{:<3}", pair.conncheck_id),
                foundation = format_args!("{:10}", pair.pair.foundation()),
                state = format_args!("{:10}", pair.state()),
                nominate = format_args!("{:5}", pair.nominate()),
                controlling = format_args!("{:5}", pair.controlling),
                local_pri = format_args!("{:10}", pair.pair.local.priority),
                remote_pri = format_args!("{:10}", pair.pair.remote.priority),
                transport = format_args!("{:4}", pair.pair.local.transport_type),
                local_cand_type = format_args!("{:5}", pair.pair.local.candidate_type),
                local_addr = format_args!("{:32}", pair.pair.local.base_address),
                remote_cand_type = format_args!("{:5}", pair.pair.remote.candidate_type),
                remote_addr = format_args!("{:32}", pair.pair.remote.address)
            );
        }
        debug!("{}", s);
    }

    fn check_response_failure(&mut self, conncheck_id: ConnCheckId) {
        let conncheck = self.pairs.mut_check_by_id(conncheck_id).unwrap();
        warn!("conncheck failure for id {conncheck_id}");
        conncheck.set_state(CandidatePairState::Failed);
        let pair = conncheck.pair.clone();
        if conncheck.nominate() {
            self.set_state(CheckListState::Failed);
        }
        self.pairs.remove_valid(&pair);
        if self.local_end_of_candidates && self.remote_end_of_candidates {
            self.check_for_failure(None);
        }
    }

    fn find_local_candidate(
        &self,
        transport: TransportType,
        addr: SocketAddr,
    ) -> Option<Candidate> {
        let f = |candidate: &Candidate| -> bool {
            candidate.transport_type == transport && candidate.base_address == addr
        };
        self.local_candidates
            .iter()
            .find(|cand| f(&cand.candidate))
            .map(|c| c.candidate.clone())
            .or_else(|| {
                if transport == TransportType::Tcp {
                    self.pairs
                        .pairs
                        .iter()
                        .find(|&check| f(&check.pair.local))
                        .map(|c| c.pair.local.clone())
                } else {
                    None
                }
            })
    }

    pub(crate) fn add_agent_for_5tuple(
        &mut self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
        turn_id: Option<StunAgentId>,
    ) -> (StunAgentId, usize) {
        self.agents
            .add_agent_for_5tuple(transport, local, remote, turn_id)
    }

    pub(crate) fn mut_agent_for_5tuple(
        &mut self,
        transport: TransportType,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(StunAgentId, &mut StunAgent)> {
        self.agents.mut_agent_for_5tuple(transport, local, remote)
    }

    pub(crate) fn agent_by_id(&self, id: StunAgentId) -> Option<&StunAgent> {
        self.agents.agent_by_id(id)
    }

    pub(crate) fn mut_agent_by_id(&mut self, id: StunAgentId) -> Option<&mut StunAgent> {
        self.agents.mut_agent_by_id(id)
    }

    pub(crate) fn mut_turn_client_by_allocated_address(
        &mut self,
        allocated_transport: TransportType,
        allocated_addr: SocketAddr,
    ) -> Option<(StunAgentId, &mut TurnClient)> {
        self.turn
            .mut_turn_client_by_allocated_address(allocated_transport, allocated_addr)
    }

    fn check_cancel(&mut self, check_id: ConnCheckId) {
        let Some(check) = self.pairs.mut_check_by_id(check_id) else {
            return;
        };
        let Some(agent_id) = check.agent_id() else {
            return;
        };
        let Some(transaction_id) = check.stun_request else {
            return;
        };
        debug!(conncheck.id = *check_id, "cancelling conncheck");
        check.set_state(CandidatePairState::Failed);
        self.agents.cancel(agent_id, transaction_id);
    }

    fn check_cancel_retransmissions(&mut self, check_id: ConnCheckId) {
        let Some(check) = self.pairs.mut_check_by_id(check_id) else {
            return;
        };
        let Some(agent_id) = check.agent_id() else {
            return;
        };
        let Some(transaction_id) = check.stun_request else {
            return;
        };
        debug!(
            conncheck.id = *check_id,
            "cancelling conncheck retransmissions"
        );
        self.agents.cancel_retransmissions(agent_id, transaction_id);
    }

    #[tracing::instrument(
        level = "debug",
        skip(self, pair),
        fields(
            checklist_id = self.checklist_id,
        )
    )]
    fn add_valid(&mut self, conncheck_id: ConnCheckId, pair: &CandidatePair) {
        if pair.local.transport_type == TransportType::Tcp
            && pair.local.tcp_type == Some(TcpType::Passive)
            && pair.local.address.port() == 9
        {
            warn!("not adding local passive tcp candidate without a valid port");
        }
        trace!(
            ttype = ?pair.local.transport_type,
            local.address = ?pair.local.address,
            remote.address = ?pair.remote.address,
            local.ctype = ?pair.local.candidate_type,
            remote.ctype = ?pair.remote.candidate_type,
            foundation = %pair.foundation(),
            "adding valid {conncheck_id}"
        );
        self.pairs.valid.push(conncheck_id);
        if let Some((_id, state)) = self.component_ids.iter_mut().find(|(id, state)| {
            *id == pair.local.component_id
                && !matches!(
                    state,
                    ComponentConnectionState::Completed | ComponentConnectionState::Connected
                )
        }) {
            *state = ComponentConnectionState::Connected;
            self.events.push_front(ConnCheckEvent::ComponentState(
                pair.local.component_id,
                ComponentConnectionState::Connected,
            ));
        }
    }

    fn foundation_not_waiting_in_progress(&self, foundation: &str) -> bool {
        for check in self
            .pairs
            .pairs
            .iter()
            .filter(|check| check.pair.foundation() == foundation)
        {
            if !self.turn.pair_has_turn_permission(&check.pair) {
                return false;
            }
            let state = check.state();
            if [CandidatePairState::InProgress, CandidatePairState::Waiting].contains(&state) {
                return false;
            }
        }
        true
    }

    #[tracing::instrument(
        level = "debug",
        skip(self, pair, now),
        fields(component.id = pair.local.component_id)
    )]
    fn nominated_pair(&mut self, pair: &CandidatePair, now: Instant) {
        if let Some(idx) = self.pairs.valid.iter().position(|&check_id| {
            self.pairs.check_by_id(check_id).is_some_and(|check| {
                check.nominate && candidate_pair_is_same_connection(&check.pair, pair)
            })
        }) {
            info!(
                ttype = ?pair.local.transport_type,
                local.address = ?pair.local.address,
                remote.address = ?pair.remote.address,
                local.ctype = ?pair.local.candidate_type,
                remote.ctype = ?pair.remote.candidate_type,
                foundation = %pair.foundation(),
                "nominated"
            );
            self.pairs
                .nominated
                .push((self.pairs.valid.remove(idx), pair.clone()));
        } else if self.ice_lite {
            self.pairs
                .nominated
                .push((ConnCheckId(usize::MAX), pair.clone()));
        } else {
            warn!("unknown nomination for pair {pair:?}");
            return;
        }
        // o Once a candidate pair for a component of a data stream has been
        //   nominated, and the state of the checklist associated with the data
        //   stream is Running, the ICE agent MUST remove all candidate pairs
        //   for the same component from the checklist and from the triggered-
        //   check queue.  If the state of a pair is In-Progress, the agent
        //   cancels the In-Progress transaction.  Cancellation means that the
        //   agent will not retransmit the Binding requests associated with the
        //   connectivity-check transaction, will not treat the lack of
        //   response to be a failure, but will wait the duration of the
        //   transaction timeout for a response.
        let triggered_to_remove = self
            .pairs
            .triggered
            .iter()
            .filter(|&check_id| {
                let Some(check) = self.pairs.check_by_id(*check_id) else {
                    return true;
                };
                check.pair.local.component_id == pair.local.component_id
            })
            .cloned()
            .collect::<Vec<_>>();
        self.pairs
            .triggered
            .retain(|check_id| !triggered_to_remove.contains(check_id));
        let nominated_ids = self.pairs.nominated.clone();
        self.pairs.pairs.retain(|check| {
            if nominated_ids
                .iter()
                .any(|(check_id, _pair)| *check_id == check.conncheck_id)
            {
                true
            } else {
                check.pair.local.component_id != pair.local.component_id
            }
        });
        // XXX: do we also need to clear self.valid?
        // o Once candidate pairs for each component of a data stream have been
        //   nominated, and the state of the checklist associated with the data
        //   stream is Running, the ICE agent sets the state of the checklist
        //   to Completed.
        let all_nominated = self.component_ids.iter().all(|(component_id, _state)| {
            self.pairs
                .nominated
                .iter()
                .any(|(_check_id, pair)| pair.local.component_id == *component_id)
        });
        if all_nominated {
            // ... Once an ICE agent sets the
            // state of the checklist to Completed (when there is a nominated pair
            // for each component of the data stream), that pair becomes the
            // selected pair for that agent and is used for sending and receiving
            // data for that component of the data stream.
            info!(
                "all {} component/s nominated, setting selected pair/s",
                self.component_ids.len()
            );
            let component_ids_selected = self.pairs.nominated.clone().iter().fold(
                Vec::new(),
                |mut component_ids_selected, (check_id, pair)| {
                    let check = self.pairs.check_by_id(*check_id);
                    let check_component_id = pair.local.component_id;
                    // Only nominate one valid candidatePair
                    if component_ids_selected.contains(&check_component_id) {
                        return component_ids_selected;
                    }
                    let component_id = check_component_id;
                    if self.component_ids.iter().any(|(id, _)| *id == component_id) {
                        let Some(agent_id) =
                            check.and_then(|check| check.agent_id()).or_else(|| {
                                if self.ice_lite {
                                    self.agents
                                        .find_agent_for_5tuple(
                                            pair.local.transport_type,
                                            pair.local.base_address,
                                            pair.remote.address,
                                        )
                                        .map(|(id, _agent)| id)
                                } else {
                                    None
                                }
                            })
                        else {
                            return component_ids_selected;
                        };
                        let turn = {
                            let turn_client = self.turn.turn_client_by_allocated_address(
                                pair.local.transport_type,
                                pair.local.base_address,
                            );
                            let ret = turn_client.map(|(_turn_id, client)| SelectedTurn {
                                transport: client.transport(),
                                local_addr: client.local_addr(),
                                remote_addr: client.remote_addr(),
                            });
                            if pair.local.candidate_type == CandidateType::Relayed {
                                trace!("turn clients: {:?}", self.turn.turn_clients);
                                debug_assert!(ret.is_some());
                                let turn_client =
                                    turn_client.expect("No TURN client for a relayed candidate?!");
                                self.turn.pending_turn_bind_channel.push_front(
                                    PendingTurnBindChannel {
                                        turn_id: turn_client.0,
                                        transport: pair.local.transport_type,
                                        peer_addr: pair.remote.address,
                                    },
                                );
                            }
                            ret
                        };
                        self.events.push_front(ConnCheckEvent::SelectedPair(
                            component_id,
                            Box::new(SelectedPair::new(pair.clone(), agent_id, turn)),
                        ));
                        debug!("trying to signal component {:?}", component_id);
                        self.events.push_front(ConnCheckEvent::ComponentState(
                            component_id,
                            ComponentConnectionState::Completed,
                        ));
                    }
                    component_ids_selected.push(check_component_id);
                    component_ids_selected
                },
            );
            self.set_state(CheckListState::Completed);
            // defer previously nominated pairs' socket removal until the grace
            // period elapses (RFC 8445 §8.3.1)
            let mut stale_checks: Vec<ConnCheck> = Vec::new();
            for component_id in component_ids_selected {
                self.pairs
                    .take_previously_nominated(component_id, &mut stale_checks);
            }
            tracing::error!("AAAAAAAAAAAAAAAAAA defering checks: {stale_checks:?}");
            self.stale_generation.defer_candidate_removal(stale_checks);
            self.stale_generation.start_timer(now);
        }
        self.dump_check_state();
    }

    fn try_nominate(&mut self) {
        let retriggered: Vec<_> = self
            .component_ids
            .iter()
            .map(|(component_id, _state)| {
                let nominated = self.pairs.pairs.iter().find(|check| check.nominate());
                nominated.or({
                    let mut valid: Vec<_> = self
                        .pairs
                        .valid
                        .iter()
                        .filter_map(|&check_id| self.pairs.check_by_id(check_id))
                        .filter(|check| {
                            check.pair.local.component_id == *component_id
                                && (check.pair.local.transport_type != TransportType::Tcp
                                    || check.pair.local.address.port() != 9)
                        })
                        .collect();
                    valid.sort_by(|check1, check2| {
                        check1
                            .pair
                            .priority(true /* if we are nominating, we are controlling */)
                            .cmp(&check2.pair.priority(true))
                    });
                    // FIXME: Nominate when there are two valid candidates
                    // what if there is only ever one valid?
                    if !valid.is_empty() {
                        Some(valid[0])
                    } else {
                        None
                    }
                })
            })
            .collect();
        trace!("retriggered {:?}", retriggered);
        // need to wait until all component have a valid pair before we send nominations
        if retriggered.iter().all(|pair| pair.is_some()) {
            self.dump_check_state();
            info!("all components have successful connchecks");
            let new_checks = retriggered
                .iter()
                .filter_map(|check| {
                    let check = check.as_ref().unwrap(); // checked earlier
                    if check.nominate() {
                        trace!(
                            "already have nominate check for component {}",
                            check.pair.local.component_id
                        );
                        None
                    } else {
                        let agent_id = check.agent_id().unwrap();
                        let mut check = ConnCheck::new(
                            self.checklist_id,
                            check.pair.clone(),
                            agent_id,
                            true,
                            self.controlling,
                            self.remote_credentials.clone(),
                        );
                        check.set_state(CandidatePairState::Waiting);
                        debug!("attempting nomination with check {}", check.conncheck_id);
                        Some(check)
                    }
                })
                .collect::<Vec<_>>();
            for check in new_checks {
                self.pairs.add_triggered(&check);
                self.pairs.add_check(check);
            }
            self.dump_check_state();
        }
    }

    fn close(&mut self) {
        self.state = CheckListState::Failed;
        self.passive_tcp_deadline = None;
        self.component_ids.clear();
        self.local_candidates.clear();
        self.remote_candidates.clear();
        self.pairs.close();
        self.turn.pending_turn_permissions.clear();
        self.agents.close();
    }

    pub fn restart(&mut self, config: &RestartStreamConfig) -> RestartRemoveChecks {
        info!(
            checklist_id = self.checklist_id,
            "restarting stream with config {config:?}"
        );
        self.dump_check_state();
        self.state = CheckListState::Running;
        self.local_end_of_candidates = false;
        self.remote_end_of_candidates = false;
        self.passive_tcp_deadline = None;
        let local_credentials = config
            .new_local_credentials
            .clone()
            .unwrap_or_else(generate_random_credentials);
        self.set_local_credentials(local_credentials);
        self.remote_credentials = None;

        let remove_pairs = self.pairs.restart();

        // Defer candidate/socket removal until after the grace period of 3 seconds in order to
        // allow old packets to be received on the old sockets after a restart.
        //
        // RFC 8445 Section 8.3.1:
        //
        //  Once a checklist has reached the Completed state, the agent SHOULD
        //  wait an additional three seconds, and then it can cease responding to
        //  checks or generating triggered checks on all local candidates other
        //  than the ones that became selected candidates.
        let checks = if config.local_remove_candidates && !self.ice_lite {
            self.local_candidates.clear();
            self.stale_generation.defer_candidate_removal(remove_pairs);
            Vec::new()
        } else {
            remove_pairs
        };
        core::mem::swap(
            &mut self.remote_candidates,
            &mut self.pending_restart_remote_candidates,
        );
        self.pending_restart_remote_candidates.clear();
        self.component_ids
            .iter_mut()
            .for_each(|(_id, state)| *state = ComponentConnectionState::New);
        RestartRemoveChecks { checks }
    }

    pub(crate) fn best_valid_pair(
        &self,
        component_id: usize,
    ) -> Option<(&CandidatePair, StunAgentId)> {
        self.pairs.best_valid_pair(component_id)
    }
}

pub(crate) struct RestartRemoveChecks {
    checks: Vec<ConnCheck>,
}

/// A builder for a [`ConnCheckListSet`]
pub struct ConnCheckListSetBuilder {
    tie_breaker: u64,
    controlling: bool,
    trickle_ice: bool,
    timing_advance: Duration,
    rto: Option<RequestRto>,
    ice_lite: bool,
}

impl ConnCheckListSetBuilder {
    fn new(tie_breaker: u64, controlling: bool) -> Self {
        Self {
            tie_breaker,
            controlling,
            trickle_ice: false,
            timing_advance: DEFAULT_MINIMUM_SET_TICK,
            rto: None,
            ice_lite: false,
        }
    }

    /// Whether ICE candidate will be trickled
    pub fn trickle_ice(mut self, trickle_ice: bool) -> Self {
        self.trickle_ice = trickle_ice;
        self
    }

    /// Set the minimum amount of time between subsequent STUN requests sent.
    ///
    /// This is known as the Ta value in the ICE specification.
    ///
    /// The default value is 50ms.
    pub fn timing_advance(mut self, ta: Duration) -> Self {
        self.timing_advance = ta;
        self
    }

    /// Configure the agent for ICE-lite usage.
    ///
    /// ICE-lite has the following limitations:
    ///  - A single host candidate is gathered per network interface and component id
    ///  - Connectivity checks are never initiated from the ICE-lite peer.
    pub fn ice_lite(mut self, ice_lite: bool) -> Self {
        self.ice_lite = ice_lite;
        self
    }

    /// Build the [`ConnCheckListSet`]
    pub fn build(self) -> ConnCheckListSet {
        ConnCheckListSet {
            checklists: Default::default(),
            tie_breaker: self.tie_breaker,
            controlling: self.controlling,
            trickle_ice: self.trickle_ice,
            checklist_i: 0,
            last_send_time: None,
            pending_messages: Default::default(),
            pending_transmits: Default::default(),
            pending_remove_sockets: Default::default(),
            completed: false,
            closed: false,
            timing_advance: self.timing_advance,
            rto: self.rto,
            ice_lite: self.ice_lite,
            consent_tids: Vec::new(),
            consent_responses: Vec::new(),
            local_consent_revoked: Vec::new(),
        }
    }
}

/// The minimum amount of time between iterations of a [`ConnCheckListSet`]
pub const DEFAULT_MINIMUM_SET_TICK: Duration = Duration::from_millis(50);

/// The grace period after an ICE restart that re-gathers, during which the previous
/// generation's local candidates (and the sockets backing the previously selected pair)
/// are kept alive so data can keep flowing on the old path (RFC 8445 §8.3.1).
pub const SOCKET_GRACE_PERIOD: Duration = Duration::from_secs(3);
// How long a component without any other remaining check waits for the peer to connect to one of
// its passive TCP candidates (no checks are sent from these, RFC 6544 Section 6.2).  The peer's
// check is a STUN transaction over TCP which times out after Ti = 39.5s (RFC 8489 Section 6.2.2).
const PASSIVE_TCP_CHECK_TIMEOUT: Duration = Duration::from_millis(39_500);
/// Minimum Ta as specified in RFC8445
pub const MIN_TIMING_ADVANCE: Duration = Duration::from_millis(5);

/// A set of [`ConnCheckList`]s within an ICE Agent.
#[derive(Debug)]
pub struct ConnCheckListSet {
    checklists: Vec<ConnCheckList>,
    tie_breaker: u64,
    controlling: bool,
    trickle_ice: bool,
    checklist_i: usize,
    last_send_time: Option<Instant>,
    pending_messages: VecDeque<CheckListSetPendingMessage>,
    pending_transmits: VecDeque<CheckListSetTransmit>,
    pending_remove_sockets: VecDeque<CheckListSetSocket>,
    completed: bool,
    closed: bool,
    timing_advance: Duration,
    rto: Option<RequestRto>,
    ice_lite: bool,
    /// Consent check TIDs: (tid, checklist_id, component_id).
    consent_tids: Vec<(TransactionId, usize, usize)>,
    /// Consent responses received since last poll: (checklist_id, component_id, consent_revoked).
    consent_responses: Vec<(usize, usize, bool)>,
    /// Local consent revocation: (checklist_id, component_id). When present,
    /// incoming Binding Requests from peer are answered with 403 Forbidden.
    local_consent_revoked: Vec<(usize, usize)>,
}

impl ConnCheckListSet {
    // TODO: add/remove a stream after start
    // TODO: cancel when agent is stopped
    /// Create a [`ConnCheckListSetBuilder`]
    pub fn builder(tie_breaker: u64, controlling: bool) -> ConnCheckListSetBuilder {
        ConnCheckListSetBuilder::new(tie_breaker, controlling)
    }

    /// Construct a new [`ConnCheckList`] and return its ID.
    pub fn new_list(&mut self) -> usize {
        let checklist_id = CONN_CHECK_LIST_COUNT.fetch_add(1, Ordering::SeqCst);
        let ret = ConnCheckList::new(
            checklist_id,
            self.controlling(),
            self.trickle_ice,
            self.ice_lite,
        );
        self.checklists.push(ret);
        checklist_id
    }

    /// Get a mutable reference to a [`ConnCheckList`] by ID
    pub fn mut_list(&mut self, id: usize) -> Option<&mut ConnCheckList> {
        self.checklists.iter_mut().find(|cl| cl.checklist_id == id)
    }

    /// Get a reference to a [`ConnCheckList`] by ID
    pub fn list(&self, id: usize) -> Option<&ConnCheckList> {
        self.checklists.iter().find(|cl| cl.checklist_id == id)
    }

    /// Whether the set is in the controlling mode.  This may change during the ICE negotiation
    /// process.
    pub fn controlling(&self) -> bool {
        self.controlling
    }

    /// Set the minimum amount of time between subsequent STUN requests sent.
    ///
    /// This is known as the Ta value in the ICE specification.
    ///
    /// The default value is 50ms.
    pub fn timing_advance(&self) -> Duration {
        self.timing_advance
    }

    /// Retrieve whether the agent is configured for ICE-lite usage.
    ///
    /// ICE-lite has the following limitations:
    ///  - A single host candidate is gathered per network interface and component id
    ///  - Connectivity checks are never initiated from the ICE-lite peer.
    pub fn ice_lite(&self) -> bool {
        self.ice_lite
    }

    /// Set the minimum amount of time between subsequent STUN requests sent.
    ///
    /// This is known as the Ta value in the ICE specification.
    ///
    /// The default value is 50ms.
    pub fn set_timing_advance(&mut self, ta: Duration) {
        self.timing_advance = ta.max(MIN_TIMING_ADVANCE);
    }

    pub fn set_request_retransmits(&mut self, rto: RequestRto) {
        for checklist in self.checklists.iter_mut() {
            let requests = checklist
                .pairs
                .pairs
                .iter()
                .filter_map(|check| check.agent_id().zip(check.stun_request))
                .collect::<Vec<_>>();
            for (agent_id, request_id) in requests {
                let Some(agent) = checklist.agents.mut_agent_by_id(agent_id) else {
                    continue;
                };
                let Some(mut transaction) = agent.mut_request_transaction(request_id) else {
                    continue;
                };
                transaction.configure_timeout_with_max(
                    rto.initial,
                    rto.retransmits,
                    rto.final_retransmit_timeout,
                    rto.max,
                );
            }
        }
        self.rto = Some(rto);
    }

    pub fn set_controlling(&mut self, controlling: bool) {
        for l in self.checklists.iter_mut() {
            l.set_controlling(controlling);
        }
    }

    pub fn set_ice_lite(&mut self, ice_lite: bool) {
        if self.ice_lite != ice_lite {
            for c in self.checklists.iter_mut() {
                c.pairs.pairs.clear();
                c.pairs.triggered.clear();
                c.ice_lite = ice_lite;
            }
            self.ice_lite = ice_lite;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_stun(
        &mut self,
        checklist_i: usize,
        transmit: &Transmit<Message<'_>>,
        agent_id: StunAgentId,
        turn_id: Option<(StunAgentId, SocketAddr)>,
        ignorable: &mut Option<RecvIgnorable>,
        now: Instant,
    ) -> bool {
        let msg = transmit.data;
        debug!("received STUN message {msg}");
        if msg.is_response() {
            match self.checklists[checklist_i]
                .stun_auth_remote
                .validate_incoming_message(&msg)
            {
                Ok(Some(_algo)) => {
                    let Some(agent) = self.checklists[checklist_i]
                        .agents
                        .mut_agent_by_id(agent_id)
                    else {
                        return false;
                    };
                    if !agent.handle_stun_message_with_time(&msg, transmit.from, now) {
                        return false;
                    }
                    self.handle_stun_response(checklist_i, &msg, transmit.from, now)
                }
                _ => false,
            }
        } else if msg.has_class(MessageClass::Request) {
            match self.checklists[checklist_i]
                .stun_auth_local
                .validate_incoming_message(&msg)
            {
                Ok(Some(_algo)) => {
                    if !msg.has_method(BINDING) {
                        return false;
                    }
                    let Some(local_cand) = self.checklists[checklist_i]
                        .find_local_candidate(transmit.transport, transmit.to)
                    else {
                        warn!("Could not find local candidate for incoming data");
                        trace!(
                            "local candidates: {:?}",
                            self.checklists[checklist_i].local_candidates
                        );
                        return false;
                    };

                    let checklist_id = self.checklists[checklist_i].checklist_id;

                    // Check for local consent revocation, if local user has
                    // revoked consent for this component, answer with 403.
                    if self.is_local_consent_revoked(checklist_id, local_cand.component_id) {
                        let code = ErrorCode::builder(ErrorCode::FORBIDDEN).build().unwrap();
                        let mut response = Message::builder_error(&msg, MessageWriteVec::new());

                        response.add_attribute(&code).unwrap();

                        self.pending_messages.push_back(CheckListSetPendingMessage {
                            checklist_id,
                            agent_id,
                            is_request: false,
                            msg: response.finish(),
                            to: transmit.from,
                            turn_id,
                            consent_cid: None,
                        });

                        return true;
                    }

                    match self.handle_binding_request(
                        checklist_i,
                        &local_cand,
                        agent_id,
                        &msg,
                        transmit.from,
                        now,
                    ) {
                        Ok(response) => {
                            self.pending_messages.push_back(CheckListSetPendingMessage {
                                checklist_id,
                                agent_id,
                                is_request: false,
                                msg: response.finish(),
                                to: transmit.from,
                                turn_id,
                                consent_cid: None,
                            });
                        }
                        Err(reason) => {
                            *ignorable = Some(RecvIgnorable {
                                checklist_id,
                                agent_id,
                                reason,
                                transaction_id: msg.transaction_id(),
                                to: transmit.from,
                                turn_id,
                            });
                        }
                    }
                    true
                }
                Ok(None) => {
                    warn!("incoming message did not have integrity");
                    let code = ErrorCode::builder(ErrorCode::UNAUTHORIZED).build().unwrap();
                    let mut response = Message::builder_error(&msg, MessageWriteVec::new());
                    response.add_attribute(&code).unwrap();
                    self.pending_messages.push_back(CheckListSetPendingMessage {
                        checklist_id: self.checklists[checklist_i].checklist_id,
                        agent_id,
                        is_request: false,
                        msg: response.finish(),
                        to: transmit.from,
                        turn_id,
                        consent_cid: None,
                    });
                    true
                }
                Err(e) => {
                    warn!("incoming message failed integrity check: {e:?}");
                    *ignorable = Some(RecvIgnorable {
                        checklist_id: self.checklists[checklist_i].checklist_id,
                        agent_id,
                        reason: IgnorableReason::IntegrityFailure,
                        transaction_id: msg.transaction_id(),
                        to: transmit.from,
                        turn_id,
                    });
                    true
                }
            }
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn incoming_data_with_agent<T: AsRef<[u8]> + core::fmt::Debug>(
        &mut self,
        checklist_i: usize,
        component_id: usize,
        transmit: Transmit<T>,
        agent_id: StunAgentId,
        turn_client_id: Option<(StunAgentId, SocketAddr)>,
        now: Instant,
        ignorable: &mut Option<RecvIgnorable>,
    ) -> HandleRecvReply<T> {
        match Message::from_bytes(transmit.data.as_ref()) {
            Ok(msg) => {
                let msg_transmit =
                    Transmit::new(msg, transmit.transport, transmit.from, transmit.to);
                if self.handle_stun(
                    checklist_i,
                    &msg_transmit,
                    agent_id,
                    turn_client_id,
                    ignorable,
                    now,
                ) {
                    return HandleRecvReply {
                        handled: true,
                        have_more_data: false,
                        data: None,
                    };
                }
            }
            Err(_) => {
                if let Some(agent) = self.checklists[checklist_i].agents.agent_by_id(agent_id)
                    && agent.is_validated_peer(transmit.from)
                {
                    let cl_id = self.checklists[checklist_i].checklist_id;

                    if self.is_local_consent_revoked(cl_id, component_id) {
                        trace!(
                            "dropping incoming data from {:?}: \
                                 local consent revoked for checklist {cl_id} \
                                 component {component_id}",
                            transmit.from
                        );

                        return HandleRecvReply {
                            handled: true,
                            ..Default::default()
                        };
                    }

                    return HandleRecvReply {
                        handled: false,
                        have_more_data: false,
                        data: Some(DataAndRange {
                            range: 0..transmit.data.as_ref().len(),
                            data: transmit.data,
                        }),
                    };
                }
            }
        }
        HandleRecvReply::default()
    }

    #[tracing::instrument(
        name = "incoming_data_or_stun",
        level = "trace",
        skip(self, checklist_i, transmit)
        fields(
            transport = %transmit.transport,
            from = %transmit.from,
            to = %transmit.to,
        )
    )]
    fn incoming_data_or_stun<T: AsRef<[u8]> + core::fmt::Debug>(
        &mut self,
        checklist_i: usize,
        component_id: usize,
        transmit: Transmit<T>,
        turn_client_id: Option<(StunAgentId, SocketAddr)>,
        now: Instant,
        ignorable: &mut Option<RecvIgnorable>,
    ) -> HandleRecvReply<T> {
        let (agent_id, checklist_i) = self.checklists[checklist_i]
            .agents
            .find_agent_for_5tuple(transmit.transport, transmit.to, transmit.from)
            .map(|agent| (agent.0, checklist_i))
            .unwrap_or_else(|| {
                // else look at all checklists
                self.checklists
                    .iter()
                    .find_map(|checklist| {
                        checklist
                            .agents
                            .find_agent_for_5tuple(transmit.transport, transmit.to, transmit.from)
                            .map(|agent| (agent.0, checklist.checklist_id))
                    })
                    .unwrap_or_else(|| {
                        let (agent_id, _agent_idx) =
                            self.checklists[checklist_i].agents.add_agent_for_5tuple(
                                transmit.transport,
                                transmit.to,
                                transmit.from,
                                None,
                            );
                        (agent_id, checklist_i)
                    })
            });

        match transmit.transport {
            TransportType::Udp => self.incoming_data_with_agent(
                checklist_i,
                component_id,
                transmit,
                agent_id,
                turn_client_id,
                now,
                ignorable,
            ),
            TransportType::Tcp => {
                // TODO: can potentially return a subset of the original data if the tcp buffer
                // is empty and the incoming data contains at least one message.
                let mut tcp_buffer = self.checklists[checklist_i]
                    .tcp_buffers
                    .entry((transmit.to, transmit.from))
                    .or_default();
                let mut handled;
                let mut have_more_data = false;
                let mut pending_range = None;
                if let TcpPush::Subslice(range) = tcp_buffer.push_data(transmit.data.as_ref()) {
                    let tcp_buffer_empty = tcp_buffer.is_empty();
                    let data_transmit = Transmit::new(
                        &transmit.data.as_ref()[range.start..range.end],
                        transmit.transport,
                        transmit.from,
                        transmit.to,
                    );
                    let ret = self.incoming_data_with_agent(
                        checklist_i,
                        component_id,
                        data_transmit,
                        agent_id,
                        turn_client_id,
                        now,
                        ignorable,
                    );
                    handled = ret.handled;
                    have_more_data = !tcp_buffer_empty;
                    if let Some(ignorable) = ignorable.take() {
                        self.send_ignorable_error(ignorable);
                    }
                    pending_range = ret.data.map(|_| range);
                    tcp_buffer = self.checklists[checklist_i]
                        .tcp_buffers
                        .get_mut(&(transmit.to, transmit.from))
                        .unwrap();
                } else {
                    handled = true;
                }

                while let Some(data) = tcp_buffer.pull_data() {
                    let data_transmit =
                        Transmit::new(&data, transmit.transport, transmit.from, transmit.to);
                    let ret = self.incoming_data_with_agent(
                        checklist_i,
                        component_id,
                        data_transmit,
                        agent_id,
                        turn_client_id,
                        now,
                        ignorable,
                    );
                    handled |= ret.handled;
                    if let Some(ignorable) = ignorable.take() {
                        self.send_ignorable_error(ignorable);
                    }
                    if ret.data.is_some() {
                        let checklist = &mut self.checklists[checklist_i];
                        have_more_data = true;
                        checklist
                            .pending_recv
                            .push_back(PendingRecv { component_id, data });
                    }
                    tcp_buffer = self.checklists[checklist_i]
                        .tcp_buffers
                        .get_mut(&(transmit.to, transmit.from))
                        .unwrap();
                }
                pending_range
                    .map(|range| HandleRecvReply {
                        handled,
                        have_more_data,
                        data: Some(DataAndRange {
                            range,
                            data: transmit.data,
                        }),
                    })
                    .unwrap_or(HandleRecvReply {
                        handled,
                        have_more_data,
                        data: None,
                    })
            }
        }
    }

    /// Provide received data to handle.  The returned values indicate what to do with the data.
    ///
    /// If [`HandleRecvReply::Handled`] is returned, then [`ConnCheckListSet::poll`] should be
    /// called at the earliest opportunity.
    #[tracing::instrument(
        name = "conncheck_incoming_data",
        level = "trace",
        ret(Display),
        skip(self, transmit)
        fields(
            transport = %transmit.transport,
            from = %transmit.from,
            to = %transmit.to,
            len = transmit.data.as_ref().len(),
        )
    )]
    pub fn incoming_data<T: AsRef<[u8]> + core::fmt::Debug>(
        &mut self,
        checklist_id: usize,
        component_id: usize,
        mut transmit: Transmit<T>,
        now: Instant,
        ignorable: &mut Option<RecvIgnorable>,
    ) -> HandleRecvReply<T> {
        let Some(mut checklist_i) = self
            .checklists
            .iter()
            .position(|cl| cl.checklist_id == checklist_id)
        else {
            warn!("no such checklist with id {checklist_id}");
            return HandleRecvReply::default();
        };

        // first de-TURN any incoming data
        let mut turn_client_id = None;
        if let Some((turn_id, turn_server_addr, checklist_i2)) = self.checklists[checklist_i]
            .turn
            .find_turn_client_for_5tuple(transmit.transport, transmit.to, transmit.from)
            .map(|(id, client)| (id, client.remote_addr(), checklist_i))
            .or_else(|| {
                self.checklists.iter().find_map(|checklist| {
                    checklist
                        .turn
                        .find_turn_client_for_5tuple(transmit.transport, transmit.to, transmit.from)
                        .map(|(id, client)| (id, client.remote_addr(), checklist_i))
                })
            })
        {
            let client = self.checklists[checklist_i]
                .turn
                .mut_turn_client_by_id(turn_id)
                .unwrap();
            match client.client.recv(transmit, now) {
                TurnRecvRet::Handled => {
                    // TODO: maybe handle turn events here?
                    trace!("TURN client handled the incoming data");
                    return HandleRecvReply {
                        handled: true,
                        ..Default::default()
                    };
                }
                TurnRecvRet::Ignored(ignored) => {
                    transmit = ignored;
                }
                TurnRecvRet::PeerData(peer) => {
                    let turn_client_transport = client.client.transport();
                    turn_client_id = Some((turn_id, turn_server_addr));
                    checklist_i = checklist_i2;
                    // FIXME: dual allocation TURN
                    let transmit = Transmit::new(
                        peer.data(),
                        peer.transport,
                        peer.peer,
                        client.client.relayed_addresses().next().unwrap().1,
                    );
                    let ret = self.incoming_data_or_stun(
                        checklist_i,
                        component_id,
                        transmit,
                        turn_client_id,
                        now,
                        ignorable,
                    );
                    if let Some(data) = ret.data.as_ref() {
                        let checklist = &mut self.checklists[checklist_i];
                        checklist.pending_recv.push_back(PendingRecv {
                            component_id,
                            data: data.as_ref().to_vec(),
                        });
                    }
                    if turn_client_transport != TransportType::Udp {
                        loop {
                            let client = self.checklists[checklist_i]
                                .turn
                                .mut_turn_client_by_id(turn_id)
                                .unwrap();
                            let Some(peer) = client.client.poll_recv(now) else {
                                break;
                            };
                            let transmit = Transmit::new(
                                peer.data(),
                                peer.transport,
                                peer.peer,
                                client.client.relayed_addresses().next().unwrap().1,
                            );
                            let ret = self.incoming_data_or_stun(
                                checklist_i,
                                component_id,
                                transmit,
                                turn_client_id,
                                now,
                                ignorable,
                            );
                            if let Some(data) = ret.data.as_ref() {
                                let checklist = &mut self.checklists[checklist_i];
                                checklist.pending_recv.push_back(PendingRecv {
                                    component_id,
                                    data: data.as_ref().to_vec(),
                                });
                            }
                        }
                    }
                    return HandleRecvReply {
                        handled: ret.handled,
                        have_more_data: true,
                        ..Default::default()
                    };
                }
                TurnRecvRet::PeerIcmp {
                    transport,
                    peer,
                    icmp_type,
                    icmp_code,
                    icmp_data: _,
                } => {
                    debug!(
                        "conncheck received ICMP(type:{icmp_type:x}, code:{icmp_code:x}) over TURN from {transport}:{peer}"
                    );
                    return HandleRecvReply {
                        handled: true,
                        ..Default::default()
                    };
                }
            }
        }

        self.incoming_data_or_stun(
            checklist_i,
            component_id,
            transmit,
            turn_client_id,
            now,
            ignorable,
        )
    }

    fn handle_binding_request(
        &mut self,
        checklist_i: usize,
        local: &Candidate,
        agent_id: StunAgentId,
        msg: &Message,
        from: SocketAddr,
        now: Instant,
    ) -> Result<MessageWriteVec, IgnorableReason> {
        let checklist = &mut self.checklists[checklist_i];
        trace!("have request {}", msg);

        if let Some(error_msg) = Message::check_attribute_types(
            msg,
            &[
                Username::TYPE,
                Fingerprint::TYPE,
                MessageIntegrity::TYPE,
                IceControlled::TYPE,
                IceControlling::TYPE,
                Priority::TYPE,
                UseCandidate::TYPE,
            ],
            &[
                Username::TYPE,
                Fingerprint::TYPE,
                MessageIntegrity::TYPE,
                Priority::TYPE,
            ],
            MessageWriteVec::new(),
        ) {
            // failure -> send error response
            return Ok(error_msg);
        }
        let peer_nominating = if let Some(use_candidate_raw) = msg.raw_attribute(UseCandidate::TYPE)
        {
            if UseCandidate::from_raw(use_candidate_raw).is_ok() {
                true
            } else {
                return Ok(Message::bad_request(msg, MessageWriteVec::new()));
            }
        } else {
            false
        };

        let priority = match msg.attribute::<Priority>() {
            Ok(p) => p.priority(),
            Err(_) => {
                return Ok(Message::bad_request(msg, MessageWriteVec::new()));
            }
        };

        let ice_controlling = msg.attribute::<IceControlling>();
        let ice_controlled = msg.attribute::<IceControlled>();

        // validate username
        if let Ok(username) = msg.attribute::<Username>() {
            let ret = validate_username(
                username,
                &checklist.local_credentials,
                checklist.remote_credentials.as_ref(),
            );
            // XXX: should we only fail remote user validation in ice-lite mode
            if !matches!(ret, Err(IgnorableReason::WrongRemoteUsername)) {
                ret?
            }
        } else {
            // existence is checked above so can only fail when the username is invalid
            return Ok(Message::bad_request(msg, MessageWriteVec::new()));
        }

        if !self.ice_lite {
            // Deal with role conflicts
            // RFC 8445 7.3.1.1.  Detecting and Repairing Role Conflicts
            trace!("checking for role conflicts");
            if let Ok(ice_controlling) = ice_controlling {
                //  o  If the agent is in the controlling role, and the ICE-CONTROLLING
                //     attribute is present in the request:
                if self.controlling {
                    if self.tie_breaker >= ice_controlling.tie_breaker() {
                        debug!(
                            "role conflict detected (controlling=true), returning ROLE_CONFLICT"
                        );
                        // *  If the agent's tiebreaker value is larger than or equal to the
                        //    contents of the ICE-CONTROLLING attribute, the agent generates
                        //    a Binding error response and includes an ERROR-CODE attribute
                        //    with a value of 487 (Role Conflict) but retains its role.
                        let mut response = Message::builder_error(msg, MessageWriteVec::new());
                        let error = ErrorCode::builder(ErrorCode::ROLE_CONFLICT)
                            .build()
                            .unwrap();
                        response.add_attribute(&error).unwrap();
                        return Ok(response_add_credentials(
                            response,
                            &mut self.checklists[checklist_i].stun_auth_local,
                        )
                        .unwrap());
                    } else {
                        debug!("role conflict detected, updating controlling state to false");
                        // *  If the agent's tiebreaker value is less than the contents of
                        //    the ICE-CONTROLLING attribute, the agent switches to the
                        //    controlled role.
                        self.controlling = false;
                        for l in self.checklists.iter_mut() {
                            l.set_controlling(false);
                        }
                    }
                }
            }
            if let Ok(ice_controlled) = ice_controlled {
                // o  If the agent is in the controlled role, and the ICE-CONTROLLED
                //    attribute is present in the request:
                if !self.controlling {
                    if self.tie_breaker >= ice_controlled.tie_breaker() {
                        debug!("role conflict detected, updating controlling state to true");
                        // *  If the agent's tiebreaker value is larger than or equal to the
                        //    contents of the ICE-CONTROLLED attribute, the agent switches to
                        //    the controlling role.
                        self.controlling = true;
                        for l in self.checklists.iter_mut() {
                            l.set_controlling(true);
                        }
                    } else {
                        debug!(
                            "role conflict detected (controlling=false), returning ROLE_CONFLICT"
                        );
                        // *  If the agent's tiebreaker value is less than the contents of
                        //    the ICE-CONTROLLED attribute, the agent generates a Binding
                        //    error response and includes an ERROR-CODE attribute with a
                        //    value of 487 (Role Conflict) but retains its role.
                        let mut response = Message::builder_error(msg, MessageWriteVec::new());
                        let error = ErrorCode::builder(ErrorCode::ROLE_CONFLICT)
                            .build()
                            .unwrap();
                        response.add_attribute(&error).unwrap();
                        return Ok(response_add_credentials(
                            response,
                            &mut self.checklists[checklist_i].stun_auth_local,
                        )
                        .unwrap());
                    }
                }
            }
            trace!("checked for role conflicts");
        }
        let checklist = &mut self.checklists[checklist_i];
        let remote = checklist
            .find_remote_candidate(local.component_id, local.transport_type, from)
            .unwrap_or_else(|| {
                debug!("no existing remote candidate for {from}");
                // If the source transport address of the request does not match any
                // existing remote candidates, it represents a new peer-reflexive remote
                // candidate.  This candidate is constructed as follows:
                //
                //   o  The priority is the value of the PRIORITY attribute in the Binding
                //      request.
                //   o  The type is peer reflexive.
                //   o  The component ID is the component ID of the local candidate to
                //      which the request was sent.
                //   o  The foundation is an arbitrary value, different from the
                //      foundations of all other remote candidates.  If any subsequent
                //      candidate exchanges contain this peer-reflexive candidate, it will
                //      signal the actual foundation for the candidate
                let mut builder = Candidate::builder(
                    local.component_id,
                    CandidateType::PeerReflexive,
                    local.transport_type,
                    /* FIXME */ "rflx",
                    from,
                )
                .priority(priority);
                if local.transport_type == TransportType::Tcp {
                    builder = builder.tcp_type(pair_tcp_type(local.tcp_type.unwrap()))
                }
                let cand = builder.build();
                debug!("new reflexive remote {:?}", cand);
                checklist.add_remote_candidate(cand.clone());
                cand
            });
        trace!("remote candidate {remote:?}");
        let pair = CandidatePair::new(local.clone(), remote);
        if self.ice_lite {
            if peer_nominating {
                checklist.dump_check_state();
                checklist.nominated_pair(&pair, now);
            }
        } else {
            // RFC 8445 Section 7.3.1.4. Triggered Checks
            if let Some(mut check) = checklist
                .pairs
                .take_matching_check(&pair, Nominate::DontCare)
            {
                // When the pair is already on the checklist:
                trace!("found existing {:?} check {:?}", check.state(), check);
                match check.state() {
                    // If the state of that pair is Succeeded, nothing further is
                    // done.
                    CandidatePairState::Succeeded => {
                        if peer_nominating && !check.nominate() {
                            debug!("existing pair succeeded -> nominate");
                            let pair = check.pair.clone();
                            let agent_id = check.agent_id().unwrap();
                            let mut new_check = ConnCheck::new(
                                checklist.checklist_id,
                                pair.clone(),
                                agent_id,
                                true,
                                self.controlling,
                                checklist.remote_credentials.clone(),
                            );
                            checklist.pairs.add_check(check);
                            new_check.set_state(CandidatePairState::Waiting);
                            checklist.add_valid(new_check.conncheck_id, &pair);
                            checklist.pairs.add_triggered(&new_check);
                            checklist.pairs.add_check(new_check);
                        } else {
                            checklist.pairs.add_check(check);
                        }
                    }
                    // If the state of that pair is In-Progress, the agent cancels the
                    // In-Progress transaction.  Cancellation means that the agent
                    // will not retransmit the Binding requests associated with the
                    // connectivity-check transaction, will not treat the lack of
                    // response to be a failure, but will wait the duration of the
                    // transaction timeout for a response.  In addition, the agent
                    // MUST enqueue the pair in the triggered checklist associated
                    // with the checklist, and set the state of the pair to Waiting,
                    // in order to trigger a new connectivity check of the pair.
                    // Creating a new connectivity check enables validating
                    // In-Progress pairs as soon as possible, without having to wait
                    // for retransmissions of the Binding requests associated with the
                    // original connectivity-check transaction.
                    CandidatePairState::InProgress => {
                        let old_check_id = check.conncheck_id;
                        let pair = check.pair.clone();
                        // TODO: ignore response timeouts

                        let agent_id = check.agent_id().unwrap();
                        let mut new_check = ConnCheck::new(
                            checklist.checklist_id,
                            pair,
                            agent_id,
                            peer_nominating,
                            self.controlling,
                            checklist.remote_credentials.clone(),
                        );
                        checklist.check_cancel_retransmissions(old_check_id);
                        checklist.pairs.add_check(check);
                        new_check.set_state(CandidatePairState::Waiting);
                        checklist.pairs.add_triggered(&new_check);
                        checklist.pairs.add_check(new_check);
                    }
                    // If the state of that pair is Waiting, Frozen, or Failed, the
                    // agent MUST enqueue the pair in the triggered checklist
                    // associated with the checklist (if not already present), and set
                    // the state of the pair to Waiting, in order to trigger a new
                    // connectivity check of the pair.  Note that a state change of
                    // the pair from Failed to Waiting might also trigger a state
                    // change of the associated checklist.
                    CandidatePairState::Waiting
                    | CandidatePairState::Frozen
                    | CandidatePairState::Failed => {
                        let mut old_check_id = None;
                        if peer_nominating && !check.nominate() {
                            old_check_id = Some(check.conncheck_id);
                            check = ConnCheck::new(
                                checklist.checklist_id,
                                check.pair.clone(),
                                agent_id,
                                peer_nominating,
                                self.controlling,
                                checklist.remote_credentials.clone(),
                            );
                        }
                        check.set_state(CandidatePairState::Waiting);
                        if let Some(old_check_id) = old_check_id {
                            checklist.check_cancel(old_check_id);
                        }
                        checklist.pairs.add_triggered(&check);
                        checklist.pairs.add_check(check);
                    }
                }
            } else {
                debug!("creating new check for pair {:?}", pair);
                let mut check = ConnCheck::new(
                    checklist.checklist_id,
                    pair,
                    agent_id,
                    peer_nominating,
                    self.controlling,
                    checklist.remote_credentials.clone(),
                );
                check.set_state(CandidatePairState::Waiting);
                checklist.pairs.add_triggered(&check);
                checklist.pairs.add_check(check);
            }
        }
        checklist.dump_check_state();

        if let Some(agent) = self.checklists[checklist_i]
            .agents
            .mut_agent_by_id(agent_id)
        {
            agent.validated_peer(from);
        }

        Ok(binding_success_response(
            msg,
            from,
            &mut self.checklists[checklist_i].stun_auth_local,
        ))
    }

    fn check_success(
        &mut self,
        checklist_i: usize,
        conncheck_id: ConnCheckId,
        addr: SocketAddr,
        controlling: bool,
        now: Instant,
    ) {
        let ice_lite = self.ice_lite;
        let checklist = &mut self.checklists[checklist_i];
        let checklist_id = checklist.checklist_id;
        checklist.check_cancel_retransmissions(conncheck_id);
        let conncheck = checklist.pairs.mut_check_by_id(conncheck_id).unwrap();
        let conncheck_id = conncheck.conncheck_id;
        let nominate = conncheck.nominate();
        info!(
            component.id = conncheck.pair.local.component_id,
            nominate = conncheck.nominate,
            ttype = ?conncheck.pair.local.transport_type,
            local.base_address = ?conncheck.pair.local.base_address,
            remote.address = ?conncheck.pair.remote.address,
            local.ctype = ?conncheck.pair.local.candidate_type,
            remote.ctype = ?conncheck.pair.remote.candidate_type,
            foundation = %conncheck.pair.foundation(),
            xor_mapped_address = ?addr,
            "succeeded in finding a connection"
        );
        conncheck.set_state(CandidatePairState::Succeeded);
        let pair = conncheck.pair.clone();
        let ok_pair = pair_construct_valid(&pair, addr);
        let agent_id = conncheck.agent_id().unwrap();
        let mut ok_check = ConnCheck::new(
            checklist_id,
            ok_pair.clone(),
            agent_id,
            false,
            self.controlling,
            checklist.remote_credentials.clone(),
        );

        if checklist.state != CheckListState::Running {
            debug!("checklist is not running, ignoring check response");
            return;
        }

        let mut pair_dealt_with = false;
        // 1.
        // If the valid pair equals the pair that generated the check, the
        // pair is added to the valid list associated with the checklist to
        // which the pair belongs; or
        if candidate_pair_is_same_connection(&pair, &ok_pair) {
            debug!(existing.id = ?conncheck_id, "found existing check");
            checklist.add_valid(conncheck_id, &pair);
            if nominate {
                checklist.dump_check_state();
                checklist.nominated_pair(&pair, now);
                return;
            }
            pair_dealt_with = true;
        } else {
            // 2.
            // If the valid pair equals another pair in a checklist, that pair
            // is added to the valid list associated with the checklist of that
            // pair.  The pair that generated the check is not added to a vali
            // list; or
            for checklist in self.checklists.iter_mut() {
                if let Some(check) = checklist.pairs.matching_check(&ok_pair, Nominate::DontCare) {
                    debug!(
                        existing.id = *check.conncheck_id,
                        "found existing check in checklist {}", checklist.checklist_id
                    );
                    let existing_id = check.conncheck_id;
                    let existing_pair = check.pair.clone();
                    // It is the existing pair that is added to the valid list, and it is
                    // that pair a nomination applies to (RFC 8445 7.2.5.3.4).  The
                    // existing check may be an ordinary (non-nominating) one — e.g. when
                    // a NAT rewrites the XOR-MAPPED-ADDRESS, a nominating check's valid
                    // pair folds into the peer-reflexive pair discovered by an earlier
                    // ordinary check on the same connection — so the nominating flag of
                    // the check that just succeeded must be carried over or the
                    // nomination would be lost.
                    if nominate && let Some(existing) = checklist.pairs.mut_check_by_id(existing_id)
                    {
                        existing.nominate = true;
                    }
                    checklist.add_valid(existing_id, &existing_pair);
                    if nominate {
                        checklist.dump_check_state();
                        checklist.nominated_pair(&existing_pair, now);
                        return;
                    }
                    pair_dealt_with = true;
                    break;
                }
            }
        }
        let checklist = &mut self.checklists[checklist_i];
        // 3.
        // If the valid pair is not in any checklist, the agent computes the
        // priority for the pair based on the priority of each candidate,
        // using the algorithm in Section 6.1.2.  The priority of the local
        // candidate depends on its type.  Unless the type is peer
        // reflexive, the priority is equal to the priority signaled for
        // that candidate in the candidate exchange.  If the type is peer
        // reflexive, it is equal to the PRIORITY attribute the agent placed
        // in the Binding request that just completed.  The priority of the
        // remote candidate is taken from the candidate information of the
        // peer.  If the candidate does not appear there, then the check has
        // been a triggered check to a new remote candidate.  In that case,
        // the priority is taken as the value of the PRIORITY attribute in
        // the Binding request that triggered the check that just completed.
        // The pair is then added to the valid list.
        if !pair_dealt_with {
            debug!("no existing check");
            // TODO: need to construct correct pair priorities and foundations,
            // just use whatever the conncheck produced for now
            ok_check.set_state(CandidatePairState::Succeeded);
            let ok_id = ok_check.conncheck_id;
            if checklist.pairs.add_check_if_not_duplicate(ok_check) {
                checklist.add_valid(ok_id, &ok_pair);
            }
            checklist.add_valid(conncheck_id, &pair);

            if nominate {
                checklist.dump_check_state();
                checklist.nominated_pair(&pair, now);
                return;
            }
        }
        if !ice_lite && controlling {
            // Try and nominate some pair
            checklist.try_nominate();
        }
    }

    #[tracing::instrument(
        level = "debug",
        skip(self, response),
        fields(
            checklist_id = self.checklists[checklist_i].checklist_id,
        ),
    )]
    fn handle_stun_response(
        &mut self,
        checklist_i: usize,
        response: &Message,
        from: SocketAddr,
        now: Instant,
    ) -> bool {
        if let Some(pos) = self
            .consent_tids
            .iter()
            .position(|(t, _, _)| *t == response.transaction_id())
        {
            let revoked = response.has_class(MessageClass::Error)
                && response
                    .attribute::<ErrorCode>()
                    .ok()
                    .is_some_and(|e| e.code() == ErrorCode::FORBIDDEN);
            let (_, checklist_id, component_id) = self.consent_tids.swap_remove(pos);

            self.consent_responses
                .push((checklist_id, component_id, revoked));

            return true;
        }

        let checklist = &mut self.checklists[checklist_i];
        let checklist_id = checklist.checklist_id;
        // find conncheck
        let conncheck = checklist
            .pairs
            .mut_check_by_stun_transaction(response.transaction_id());
        let conncheck = match conncheck {
            Some(conncheck) => conncheck,
            None => {
                checklist.dump_check_state();
                warn!("No existing check available, ignoring");
                return false;
            }
        };
        let conncheck_id = conncheck.conncheck_id;

        // if response success:
        // if mismatched address -> fail
        if from != conncheck.pair.remote.address {
            warn!(
                "response came from different ip {:?} than candidate {:?}",
                from, conncheck.pair.remote.address
            );
            checklist.check_response_failure(conncheck_id);
            return true;
        }

        // if response error -> fail TODO: might be a recoverable error!
        if response.has_class(MessageClass::Error) {
            if let Ok(err) = response.attribute::<ErrorCode>()
                && err.code() == ErrorCode::ROLE_CONFLICT
            {
                info!("Role conflict received {}", response);
                let new_role = !conncheck.controlling;
                info!(
                    old_role = self.controlling,
                    new_role, "Role Conflict changing controlling from"
                );
                if self.controlling != new_role {
                    let old_pair = conncheck.pair.clone();
                    let old_conncheck_id = conncheck.conncheck_id;
                    self.controlling = new_role;
                    let agent_id = conncheck.agent_id().unwrap();
                    let mut conncheck = ConnCheck::new(
                        checklist_id,
                        conncheck.pair.clone(),
                        agent_id,
                        false,
                        self.controlling,
                        checklist.remote_credentials.clone(),
                    );
                    conncheck.set_state(CandidatePairState::Waiting);
                    checklist.check_cancel(old_conncheck_id);
                    checklist.pairs.add_triggered(&conncheck);
                    checklist.pairs.add_check(conncheck);
                    checklist.pairs.remove_valid(&old_pair);
                }
                checklist.dump_check_state();
                return true;
            }
            // FIXME: some failures are recoverable
            warn!("error response {}", response);
            self.checklists[checklist_i].check_response_failure(conncheck_id);
        }

        if let Ok(xor) = response.attribute::<XorMappedAddress>() {
            let xor_addr = xor.addr(response.transaction_id());
            self.check_success(checklist_i, conncheck_id, xor_addr, self.controlling, now);
            return true;
        }

        self.checklists[checklist_i].check_response_failure(conncheck_id);
        true
    }

    fn perform_conncheck(
        &mut self,
        checklist_i: usize,
        conncheck_id: ConnCheckId,
        now: Instant,
    ) -> Result<Option<CheckListSetSocket>, StunError> {
        let checklist = &mut self.checklists[checklist_i];
        let checklist_id = checklist.checklist_id;
        let local_credentials = checklist.local_credentials.clone();
        let remote_credentials = checklist
            .remote_credentials
            .clone()
            .expect("No remote credentials on check!");

        let conncheck = checklist.pairs.mut_check_by_id(conncheck_id).unwrap();
        let turn_id = {
            let transport = conncheck.pair.local.transport_type;
            let base_addr = conncheck.pair.local.base_address;
            checklist
                .turn
                .turn_client_by_allocated_address(transport, base_addr)
                .map(|(id, client)| (id, client.remote_addr()))
        };
        let component_id = conncheck.pair.local.component_id;
        for (cid, state) in checklist.component_ids.iter_mut() {
            if *cid == component_id
                && [
                    ComponentConnectionState::New,
                    ComponentConnectionState::Failed,
                ]
                .contains(state)
            {
                *state = ComponentConnectionState::Connecting;
                checklist.events.push_front(ConnCheckEvent::ComponentState(
                    component_id,
                    ComponentConnectionState::Connecting,
                ));
            }
        }

        debug!("starting connectivity check {}", conncheck.conncheck_id);
        if conncheck.stun_request.is_some() {
            panic!("Attempt was made to start an already started check");
        }

        let agent_id = match &conncheck.variant {
            ConnCheckVariant::Tcp(_tcp) => {
                if let Some((turn_id, turn_addr)) = turn_id {
                    let relayed_addr = conncheck.pair.local.base_address;
                    let remote_addr = conncheck.pair.remote.address;
                    let conncheck_id = conncheck.conncheck_id;
                    checklist
                        .turn
                        .pending_turn_tcp_connect
                        .push(PendingTurnTcp {
                            turn_id,
                            conncheck_id,
                            relayed_addr,
                            turn_addr,
                            peer_addr: remote_addr,
                            turn_connect_id: None,
                            allocated: false,
                        });
                    let Some(client) = checklist.turn.mut_turn_client_by_id(turn_id) else {
                        checklist.turn.pending_turn_tcp_connect.pop();
                        return Ok(None);
                    };
                    client.client.tcp_connect(remote_addr, now).unwrap();
                    return Ok(None);
                } else {
                    return Ok(Some(CheckListSetSocket {
                        checklist_id,
                        component_id: conncheck.pair.local.component_id,
                        transport: TransportType::Tcp,
                        local_addr: conncheck.pair.local.base_address,
                        remote_addr: conncheck.pair.remote.address,
                    }));
                }
            }
            ConnCheckVariant::Agent(agent_id) => agent_id,
        };

        let stun_request = ConnCheck::generate_stun_request(
            &conncheck.pair,
            conncheck.nominate,
            self.controlling,
            self.tie_breaker,
            local_credentials,
            remote_credentials,
        )
        .unwrap();
        conncheck.stun_request = Some(stun_request.transaction_id());
        conncheck.controlling = self.controlling;
        let remote_addr = conncheck.pair.remote.address;

        self.pending_messages
            .push_front(CheckListSetPendingMessage {
                checklist_id,
                agent_id: *agent_id,
                turn_id,
                is_request: true,
                msg: stun_request.finish(),
                to: remote_addr,
                consent_cid: None,
            });
        Ok(None)
    }

    #[tracing::instrument(
        level = "debug",
        ret,
        skip(self),
        fields(
             checklist_id = self.checklists[self.checklist_i].checklist_id,
        ),
    )]
    // RFC8445: 6.1.4.2. Performing Connectivity Checks
    fn next_check(&mut self) -> Option<ConnCheckId> {
        if self.ice_lite {
            return None;
        }

        let checklist = &mut self.checklists[self.checklist_i];
        {
            if checklist.state != CheckListState::Running {
                // A non-running checklist has no next check
                return None;
            }
            checklist.dump_check_state();
        }

        // 1.  If the triggered-check queue associated with the checklist
        //     contains one or more candidate pairs, the agent removes the top
        //     pair from the queue, performs a connectivity check on that pair,
        //     puts the candidate pair state to In-Progress, and aborts the
        //     subsequent steps.
        if let Some(check) = checklist.pairs.next_triggered() {
            check.remote_credentials.as_ref()?;
            trace!("next check was a triggered check {:?}", check);
            Some(check.conncheck_id)
        // 3.  If there are one or more candidate pairs in the Waiting state,
        //     the agent picks the highest-priority candidate pair (if there are
        //     multiple pairs with the same priority, the pair with the lowest
        //     component ID is picked) in the Waiting state, performs a
        //     connectivity check on that pair, puts the candidate pair state to
        //     In-Progress, and aborts the subsequent steps.
        } else if let Some(check) = checklist.pairs.next_waiting() {
            check.remote_credentials.as_ref()?;
            trace!("next check was a waiting check {:?}", check);
            Some(check.conncheck_id)
        } else {
            // TODO: cache this locally somewhere
            // TODO: iter()ize this
            // 2.  If there is no candidate pair in the Waiting state, and if there
            //     are one or more pairs in the Frozen state, the agent checks the
            //     foundation associated with each pair in the Frozen state.  For a
            //     given foundation, if there is no pair (in any checklist in the
            //     checklist set) in the Waiting or In-Progress state, the agent
            //     puts the candidate pair state to Waiting and continues with the
            //     next step.
            let mut foundations_not_waiting_in_progress = BTreeSet::new();
            for checklist in self.checklists.iter() {
                for f in checklist.pairs.foundations() {
                    if self
                        .checklists
                        .iter()
                        .all(|checklist| checklist.foundation_not_waiting_in_progress(&f))
                    {
                        foundations_not_waiting_in_progress.insert(f);
                    }
                }
            }
            trace!(
                "current foundations not waiting or in progress: {:?}",
                foundations_not_waiting_in_progress
            );

            let mut foundations_check_added = BTreeSet::new();
            for checklist in self.checklists.iter_mut() {
                for check in checklist.pairs.pairs.iter_mut() {
                    if check.state() != CandidatePairState::Frozen {
                        continue;
                    }
                    if !foundations_not_waiting_in_progress
                        .iter()
                        .any(|f| f == &check.pair.foundation())
                    {
                        continue;
                    }
                    if foundations_check_added
                        .iter()
                        .any(|f| f == &check.pair.foundation())
                    {
                        continue;
                    }
                    check.set_state(CandidatePairState::Waiting);
                    foundations_check_added.insert(check.pair.foundation());
                }
            }

            let checklist = &mut self.checklists[self.checklist_i];
            if let Some(check) = checklist.pairs.next_waiting() {
                check.remote_credentials.as_ref()?;
                trace!("next check was a frozen check {:?}", check);
                check.set_state(CandidatePairState::InProgress);
                Some(check.conncheck_id)
            } else {
                // XXX: may need to return a check from a different checklist
                trace!("no next check for stream");
                None
            }
        }
    }

    fn remove_check_resources(&mut self, checklist_i: usize, check: ConnCheck, now: Instant) {
        let ConnCheckVariant::Agent(check_agent_id) = check.variant else {
            return;
        };
        let checklist = &mut self.checklists[checklist_i];
        let checklist_id = checklist.checklist_id;
        // another pair uses the same agent, do not remove yet
        if checklist.pairs.any_check_with_agent(check_agent_id) {
            return;
        }
        // a local candidate still references the same agent (e.g. after an ICE restart that
        // keeps the local candidates), do not remove yet.  Any future check generated from that
        // local candidate will reuse this agent.
        if checklist.local_candidates.iter().any(|local| {
            if let LocalCandidateVariant::Agent(agent_id) = local.variant {
                agent_id == check_agent_id
            } else {
                false
            }
        }) {
            return;
        }

        let Some(agent) = checklist.agents.remove_agent_by_id(check_agent_id) else {
            return;
        };

        let transport = agent.transport();
        let local_addr = agent.local_addr();
        let remote_addr = agent.remote_addr();
        debug!("found agent {transport}: {local_addr} -> {remote_addr:?} to maybe remove");

        let base_addr = check.pair.local.base_address;

        if let Some((turn_id, _turn_client)) = checklist
            .turn
            .mut_turn_client_by_allocated_address(transport, base_addr)
        {
            if self.checklists.iter().any(|checklist| {
                checklist
                    .pairs
                    .any_check_has_turn_allocated_address(base_addr)
            }) {
                // TODO: remove permission for remote address here
                warn!(
                    "should remove {transport} permission from {local_addr} to {}",
                    check.pair.remote.address.ip()
                );
                return;
            }
            let checklist = &mut self.checklists[checklist_i];
            let mut client = checklist.turn.remove_turn_client_by_id(turn_id).unwrap();
            let _ = client.client.delete(now);
            checklist
                .turn
                .pending_delete_turn_clients
                .push(CheckTurnClient {
                    id: turn_id,
                    client: client.client,
                    component_id: client.component_id,
                    local_tcp_sockets: Default::default(),
                });
            // socket remove will occur when the delete reply is received, or on timeout
            return;
        }
        let checklist = &mut self.checklists[checklist_i];
        if checklist
            .turn
            .turn_clients
            .iter()
            .chain(checklist.turn.pending_delete_turn_clients.iter())
            .any(|client| {
                client.client.transport() == transport
                    && client.client.local_addr() == local_addr
                    && if transport == TransportType::Tcp {
                        remote_addr == Some(client.client.remote_addr())
                    } else {
                        true
                    }
            })
        {
            return;
        }
        match transport {
            TransportType::Udp => {
                self.pending_remove_sockets.push_back(CheckListSetSocket {
                    checklist_id,
                    component_id: check.pair.local.component_id,
                    transport,
                    local_addr,
                    remote_addr: "0.0.0.0:0".parse().unwrap(),
                });
            }
            TransportType::Tcp => {
                self.pending_remove_sockets.push_back(CheckListSetSocket {
                    checklist_id,
                    component_id: check.pair.local.component_id,
                    transport,
                    local_addr,
                    remote_addr: remote_addr.unwrap(),
                });
            }
        }
    }

    fn maybe_remove_sockets(&mut self, checklist_i: usize, now: Instant) {
        let checklist = &mut self.checklists[checklist_i];
        for failed in checklist
            .pairs
            .prune_checks_with(|check| check.state == CandidatePairState::Failed)
        {
            self.remove_check_resources(checklist_i, failed, now);
        }
    }

    pub fn remove_checks(
        &mut self,
        checklist_id: usize,
        checks: RestartRemoveChecks,
        now: Instant,
    ) {
        let Some(checklist_i) = self
            .checklists
            .iter()
            .position(|cl| cl.checklist_id == checklist_id)
        else {
            return;
        };
        for check in checks.checks {
            self.remove_check_resources(checklist_i, check, now);
        }
        self.completed = false;
    }

    /// Advance the set state machine.  Should be called repeatedly until
    /// [`CheckListSetPollRet::WaitUntil`] is returned.
    #[tracing::instrument(name = "check_set_poll", level = "debug", ret, skip(self))]
    pub fn poll(&mut self, now: Instant) -> CheckListSetPollRet {
        // Drain pending consent freshness responses first.
        if let Some((checklist_id, cid, revoked)) = self.consent_responses.pop() {
            return CheckListSetPollRet::Event {
                checklist_id,
                event: ConnCheckEvent::ConsentResponseReceived(cid, revoked),
            };
        }

        if !self.pending_transmits.is_empty() || !self.pending_messages.is_empty() {
            trace!("have pending transmits/messages");
            return CheckListSetPollRet::WaitUntil(now);
        }

        let mut n_running = 0;
        let mut all_failed = true;
        let mut all_turn_closed = self.closed;
        let start_idx = self.checklist_i;
        let mut lowest_wait = now + Duration::from_secs(99999);
        loop {
            if self.checklists.is_empty() {
                if self.closed {
                    return CheckListSetPollRet::Closed;
                }
                return CheckListSetPollRet::WaitUntil(lowest_wait);
            }
            self.checklist_i = (self.checklist_i + 1) % self.checklists.len();

            let checklist = &mut self.checklists[self.checklist_i];
            for check in checklist.stale_generation.take_expired(now) {
                self.remove_check_resources(self.checklist_i, check, now);
            }

            let checklist = &mut self.checklists[self.checklist_i];
            while let Some(pending) = checklist.turn.pending_turn_bind_channel.pop_back() {
                let Some(client) = checklist.turn.mut_turn_client_by_id(pending.turn_id) else {
                    continue;
                };
                match client
                    .client
                    .bind_channel(pending.transport, pending.peer_addr, now)
                {
                    Ok(()) | Err(BindChannelError::AlreadyExists) => (),
                    Err(BindChannelError::ExpiredChannelExists(expiry)) => {
                        warn!("channel bind will not succeed for {:?}", expiry - now);
                    }
                    Err(err) => {
                        warn!(
                            "Unhandled error attempting to bind channel over {} to {}: {err:?}",
                            pending.transport, pending.peer_addr
                        );
                    }
                }
            }
            while let Some((turn_id, transport, remote_ip)) =
                checklist.turn.pending_turn_permissions.pop_back()
            {
                trace!(
                    "have pending turn permission for id {turn_id:?}, {transport:?}, {remote_ip}"
                );
                let Some(client) = checklist.turn.mut_turn_client_by_id(turn_id) else {
                    continue;
                };

                if let Err(e) = client.client.create_permission(transport, remote_ip, now) {
                    warn!(
                        "received error trying to create a permission to {:?}: {e}",
                        remote_ip
                    );
                }
            }

            let checklist_id = checklist.checklist_id;
            for client in checklist.turn.turn_clients.iter_mut() {
                let turn_id = client.id;
                while let Some(event) = client.client.poll_event() {
                    match event {
                        TurnEvent::AllocationCreated(_, _) => (),
                        TurnEvent::AllocationCreateFailed(_family) => (),
                        TurnEvent::PermissionCreated(_transport, _peer_addr) => {
                            /*
                            for idx in 0..checklist.pairs.len() {
                                let check = &mut checklist.pairs[idx];
                                if check.pair.local.candidate_type != CandidateType::Relayed
                                    || check.pair.remote.address.ip() != peer_addr
                                    || check.pair.local.transport_type != transport
                                    || !matches!(
                                        check.state,
                                        CandidatePairState::Failed | CandidatePairState::Succeeded
                                    )
                                {
                                    continue;
                                }
                            }*/
                        }
                        TurnEvent::PermissionCreateFailed(transport, peer_addr) => {
                            checklist
                                .pairs
                                .turn_permission_create_failed(transport, peer_addr);
                        }
                        TurnEvent::ChannelCreated(_transport, _peer_addr) => (),
                        TurnEvent::ChannelCreateFailed(_transport, _addr) => (),
                        TurnEvent::TcpConnected(peer_addr) => {
                            let Some(idx) =
                                checklist.turn.pending_turn_tcp_connect.iter().position(
                                    |pending| {
                                        pending.peer_addr == peer_addr && pending.turn_id == turn_id
                                    },
                                )
                            else {
                                continue;
                            };
                            let pending = checklist.turn.pending_turn_tcp_connect.swap_remove(idx);
                            let Some(conncheck) =
                                checklist.pairs.mut_check_by_id(pending.conncheck_id)
                            else {
                                continue;
                            };
                            let agent_id = if let Some(local_agent) = checklist
                                .agents
                                .find_agent_for_5tuple(
                                    TransportType::Tcp,
                                    pending.relayed_addr,
                                    pending.peer_addr,
                                )
                                .map(|(id, _agent)| id)
                            {
                                local_agent
                            } else {
                                let agent =
                                    StunAgent::builder(TransportType::Tcp, pending.relayed_addr)
                                        .remote_addr(pending.peer_addr)
                                        .build();
                                let (agent_id, _idx) =
                                    checklist.agents.add_agent(agent, Some(turn_id));
                                agent_id
                            };
                            conncheck.variant = ConnCheckVariant::Agent(agent_id);

                            conncheck.controlling = self.controlling;
                            conncheck.set_state(CandidatePairState::Waiting);
                        }
                        TurnEvent::TcpConnectFailed(peer_addr) => {
                            let Some(idx) = checklist
                                .turn
                                .pending_turn_tcp_connect
                                .iter()
                                .position(|pending| pending.peer_addr == peer_addr)
                            else {
                                continue;
                            };
                            let _pending = checklist.turn.pending_turn_tcp_connect.swap_remove(idx);
                            checklist.pairs.turn_tcp_connect_failed(peer_addr);
                        }
                    }
                }

                match client.client.poll(now) {
                    TurnPollRet::Closed => (),
                    TurnPollRet::WaitUntil(wait) => {
                        all_turn_closed = false;
                        lowest_wait = lowest_wait.min(
                            wait.max(
                                self.last_send_time
                                    .map(|last_send| last_send + self.timing_advance)
                                    .unwrap_or(now),
                            ),
                        );
                    }
                    TurnPollRet::TcpClose {
                        local_addr,
                        remote_addr,
                    } => {
                        return CheckListSetPollRet::RemoveSocket {
                            checklist_id,
                            component_id: client.component_id,
                            transport: client.client.transport(),
                            local_addr,
                            remote_addr,
                        };
                    }
                    TurnPollRet::AllocateTcpSocket {
                        id,
                        socket,
                        peer_addr,
                    } => {
                        let Some(pending) = checklist
                            .turn
                            .pending_turn_tcp_connect
                            .iter_mut()
                            .find(|pending| {
                                pending.turn_id == turn_id
                                    && pending.peer_addr == peer_addr
                                    && pending.turn_addr == socket.to
                            })
                        else {
                            continue;
                        };
                        pending.turn_connect_id = Some(id);
                        return CheckListSetPollRet::AllocateSocket {
                            checklist_id,
                            component_id: 1,
                            transport: socket.transport,
                            local_addr: socket.from,
                            remote_addr: socket.to,
                        };
                    }
                }
            }
            let mut idx = 0;
            while let Some(client) = checklist.turn.pending_delete_turn_clients.get_mut(idx) {
                // ignore all events
                while client.client.poll_event().is_some() {}
                match client.client.poll(now) {
                    TurnPollRet::Closed => {
                        let client = checklist.turn.pending_delete_turn_clients.remove(idx);
                        let transport = client.client.transport();
                        if checklist
                            .agents
                            .find_agent_for_5tuple(
                                transport,
                                client.client.local_addr(),
                                client.client.remote_addr(),
                            )
                            .is_none()
                        {
                            return CheckListSetPollRet::RemoveSocket {
                                checklist_id,
                                component_id: client.component_id,
                                transport,
                                local_addr: client.client.local_addr(),
                                remote_addr: client.client.remote_addr(),
                            };
                        }
                        continue;
                    }
                    TurnPollRet::WaitUntil(wait) => {
                        // TODO: configuration for time limit on TURN closure.
                        all_turn_closed = false;
                        if wait == now {
                            return CheckListSetPollRet::WaitUntil(
                                lowest_wait.min(
                                    wait.max(
                                        self.last_send_time
                                            .map(|last_send| last_send + self.timing_advance)
                                            .unwrap_or(now),
                                    ),
                                ),
                            );
                        }
                        lowest_wait = lowest_wait.min(
                            wait.max(
                                self.last_send_time
                                    .map(|last_send| last_send + self.timing_advance)
                                    .unwrap_or(now),
                            ),
                        );
                    }
                    TurnPollRet::TcpClose {
                        local_addr,
                        remote_addr,
                    } => {
                        return CheckListSetPollRet::RemoveSocket {
                            checklist_id: checklist.checklist_id,
                            // FIXME: hardcoded component
                            component_id: 1,
                            transport: client.client.transport(),
                            local_addr,
                            remote_addr,
                        };
                    }
                    // ignoring allocation for closing TURN
                    TurnPollRet::AllocateTcpSocket {
                        id: _,
                        socket: _,
                        peer_addr: _,
                    } => continue,
                }
                idx += 1;
            }

            if let Some(event) = checklist.poll_event() {
                return CheckListSetPollRet::Event {
                    checklist_id,
                    event,
                };
            }

            let checklist_state = checklist.state();
            if checklist_state == CheckListState::Running {
                n_running += 1;
                for check in checklist.pairs.pairs.iter_mut() {
                    if check.state != CandidatePairState::InProgress {
                        continue;
                    }
                    let conncheck_id = check.conncheck_id;
                    if let Some(agent_id) = check.agent_id() {
                        if let Some(agent) = checklist.agents.mut_agent_by_id(agent_id) {
                            trace!("polling existing stun request for check {conncheck_id}");
                            match agent.poll(now) {
                                StunAgentPollRet::TransactionTimedOut(request) => {
                                    checklist.agents.cancel_retransmissions(agent_id, request);
                                    check.set_state(CandidatePairState::Failed);
                                }
                                StunAgentPollRet::TransactionCancelled(request) => {
                                    checklist.agents.cancel_retransmissions(agent_id, request);
                                    check.set_state(CandidatePairState::Failed);
                                }
                                StunAgentPollRet::WaitUntil(wait) => {
                                    trace!("stun poll ret {wait:?}");
                                    lowest_wait = lowest_wait.min(
                                        wait.max(
                                            self.last_send_time
                                                .map(|last_send| last_send + self.timing_advance)
                                                .unwrap_or(now),
                                        ),
                                    );
                                }
                            }
                        } else {
                            warn!(
                                "Failed to retrieve stun agent for check {}",
                                check.conncheck_id
                            );
                        }
                    }
                }
            }
            checklist.check_for_failure(Some(now));
            if checklist.state() == CheckListState::Running
                && let Some(deadline) = checklist.passive_tcp_deadline.filter(|&d| d > now)
            {
                lowest_wait = lowest_wait.min(deadline);
            }
            trace!(
                "checklist id:{} state: {:?}",
                checklist_id,
                checklist.state()
            );
            if checklist.state() == CheckListState::Failed {
                if checklist_state == CheckListState::Running {
                    n_running -= 1;
                }
            } else {
                all_failed = false;
            }
            if checklist_state == CheckListState::Running {
                trace!("last send time {:?}", self.last_send_time);
                if let Some(last_send) = self.last_send_time
                    && last_send + self.timing_advance > now
                {
                    trace!("last send time too close to the past, waiting");
                    return CheckListSetPollRet::WaitUntil(
                        lowest_wait.min(last_send + self.timing_advance),
                    );
                }
            }

            let conncheck_id = match self.next_check() {
                Some(c) => c,
                None => {
                    if start_idx == self.checklist_i {
                        debug!(
                            "nothing to do yet n-running:{n_running} completed:{} all-failed:{all_failed} turn-closed:{all_turn_closed}",
                            self.completed
                        );
                        // we looked at them all and none of the checklist could find anything to
                        // do
                        if n_running == 0 && !self.completed {
                            self.completed = true;
                            return CheckListSetPollRet::Completed;
                        } else if let Some(remove) = self.pending_remove_sockets.pop_front() {
                            return remove.into_remove();
                        } else if all_failed && all_turn_closed {
                            return CheckListSetPollRet::Closed;
                        } else {
                            return CheckListSetPollRet::WaitUntil(lowest_wait);
                        }
                    } else {
                        continue;
                    }
                }
            };

            trace!("starting conncheck");
            match self.perform_conncheck(self.checklist_i, conncheck_id, now) {
                Ok(Some(socket)) => return socket.into_allocate(),
                Ok(None) => {
                    let checklist = &mut self.checklists[self.checklist_i];
                    if let Some(event) = checklist.poll_event() {
                        let checklist_id = checklist.checklist_id;
                        if matches!(event, ConnCheckEvent::SelectedPair(_, _)) {
                            self.maybe_remove_sockets(self.checklist_i, now);
                        }
                        return CheckListSetPollRet::Event {
                            checklist_id,
                            event,
                        };
                    } else {
                        return CheckListSetPollRet::WaitUntil(now);
                    }
                }
                Err(e) => warn!("failed to perform check: {e:?}"),
            }
        }
    }

    #[tracing::instrument(name = "check_set_poll_transmit", level = "trace", skip(self))]
    pub fn poll_transmit(&mut self, now: Instant) -> Option<CheckListSetTransmit> {
        if let Some(pending) = self.pending_transmits.pop_back() {
            trace!(
                "pending {} {} -> {} transmit of {} bytes",
                pending.transmit.transport,
                pending.transmit.from,
                pending.transmit.to,
                pending.transmit.data.len()
            );
            return Some(pending);
        }

        let rto = self.rto.clone();
        // Collect consent TIDs to record after the mutable borrow on
        // `checklist` is released.
        let mut deferred_consent_tids: Vec<(TransactionId, usize, usize)> = Vec::new();

        while let Some(pending) = self.pending_messages.pop_back() {
            let Some(checklist) = self.mut_list(pending.checklist_id) else {
                continue;
            };
            let Some(agent) = checklist.agents.mut_agent_by_id(pending.agent_id) else {
                continue;
            };
            if pending.is_request {
                let hdr = MessageHeader::from_bytes(&pending.msg).unwrap();
                debug!(
                    "Sending request {hdr:?} to {:?} using agent: {:?} and turn id {:?}",
                    pending.to, pending.agent_id, pending.turn_id
                );
                match agent.send_request(pending.msg, pending.to, now) {
                    Ok(transmit) => {
                        if let Some(cid) = pending.consent_cid {
                            deferred_consent_tids.push((
                                hdr.transaction_id(),
                                pending.checklist_id,
                                cid,
                            ));
                        }

                        let transport = transmit.transport;
                        let transmit =
                            transmit.reinterpret_data(|data| transmit_send(transport, data));
                        if let Some(rto) = rto.as_ref() {
                            let mut request = agent
                                .mut_request_transaction(hdr.transaction_id())
                                .expect("Just sent request does not exist!");
                            request.configure_timeout_with_max(
                                rto.initial,
                                rto.retransmits,
                                rto.final_retransmit_timeout,
                                rto.max,
                            );
                        }
                        if let Some((turn_id, _turn_to)) = pending.turn_id {
                            let transport = transmit.transport;
                            let Some(client) = checklist.turn.mut_turn_client_by_id(turn_id) else {
                                continue;
                            };
                            match client
                                .client
                                .send_to(transport, pending.to, transmit.data, now)
                            {
                                Ok(transmit) => {
                                    if let Some(transmit) = transmit {
                                        self.last_send_time = Some(now);
                                        return Some(CheckListSetTransmit {
                                            checklist_id: pending.checklist_id,
                                            transmit: transmit_send_build_unframed(transmit),
                                        });
                                    }
                                }
                                Err(e) => warn!("error sending: {e}"),
                            }
                        } else {
                            if !deferred_consent_tids.is_empty() {
                                self.consent_tids.append(&mut deferred_consent_tids);
                            }
                            self.last_send_time = Some(now);
                            return Some(CheckListSetTransmit {
                                checklist_id: pending.checklist_id,
                                transmit,
                            });
                        }
                    }
                    Err(e) => warn!("error sending: {e}"),
                }
            } else {
                debug!("Sending response {:?} to {:?}", pending.msg, pending.to);
                match agent.send(pending.msg, pending.to, now) {
                    Ok(transmit) => {
                        let transport = transmit.transport;
                        let transmit =
                            transmit.reinterpret_data(|data| transmit_send(transport, data));
                        if let Some((turn_id, _turn_to)) = pending.turn_id {
                            let Some(client) = checklist.turn.mut_turn_client_by_id(turn_id) else {
                                continue;
                            };
                            match client
                                .client
                                .send_to(transport, pending.to, transmit.data, now)
                            {
                                Ok(transmit) => {
                                    if let Some(transmit) = transmit {
                                        self.last_send_time = Some(now);
                                        return Some(CheckListSetTransmit {
                                            checklist_id: pending.checklist_id,
                                            transmit: transmit_send_build_unframed(transmit),
                                        });
                                    }
                                }
                                Err(e) => warn!("error sending: {e}"),
                            }
                        } else {
                            self.last_send_time = Some(now);
                            return Some(CheckListSetTransmit {
                                checklist_id: pending.checklist_id,
                                transmit,
                            });
                        }
                    }
                    Err(e) => warn!("error sending: {e}"),
                }
            }
        }

        self.consent_tids.append(&mut deferred_consent_tids);

        if self
            .last_send_time
            .is_some_and(|last_send| last_send + self.timing_advance > now)
        {
            return None;
        }

        for checklist_i in 0..self.checklists.len() {
            let checklist = &mut self.checklists[checklist_i];
            let checklist_id = checklist.checklist_id;
            for check_agent in checklist.agents.agents.iter_mut() {
                let turn_id = check_agent.turn_id;
                if let Some(turn_id) = turn_id {
                    let Some(transmit) = check_agent.agent.poll_transmit(now) else {
                        continue;
                    };
                    let transmit = transmit.reinterpret_data(|data| data.to_vec());

                    let transport = transmit.transport;
                    let client = checklist.turn.mut_turn_client_by_id(turn_id).unwrap();
                    match client
                        .client
                        .send_to(transport, transmit.to, transmit.data, now)
                    {
                        Ok(transmit) => {
                            if let Some(transmit) = transmit {
                                self.last_send_time = Some(now);
                                return Some(CheckListSetTransmit {
                                    checklist_id,
                                    transmit: transmit_send_build_unframed(transmit),
                                });
                            }
                        }
                        Err(e) => warn!("error sending: {e}"),
                    }
                } else {
                    let Some(transmit) = check_agent.agent.poll_transmit(now) else {
                        continue;
                    };

                    let transport = transmit.transport;
                    self.last_send_time = Some(now);
                    return Some(CheckListSetTransmit {
                        checklist_id,
                        transmit: transmit.reinterpret_data(|data| transmit_send(transport, data)),
                    });
                }
            }

            //let checklist = &mut self.checklists[checklist_i];
            for client in checklist.turn.turn_clients.iter_mut() {
                let Some(transmit) = client.client.poll_transmit(now) else {
                    continue;
                };

                self.last_send_time = Some(now);
                return Some(CheckListSetTransmit {
                    checklist_id,
                    transmit: transmit_send_unframed(transmit),
                });
            }

            for client in checklist.turn.pending_delete_turn_clients.iter_mut() {
                let Some(transmit) = client.client.poll_transmit(now) else {
                    continue;
                };

                self.last_send_time = Some(now);
                return Some(CheckListSetTransmit {
                    checklist_id,
                    transmit: transmit_send_unframed(transmit),
                });
            }
        }
        None
    }

    /// Report a reply (success or failure) to a TCP connection attempt.
    /// [`ConnCheckListSet::poll`] should be called at the earliest opportunity.
    #[tracing::instrument(
        level = "debug",
        skip(self, checklist_id, component_id),
        fields(
            checklist.id = checklist_id,
            component.id = component_id,
            ?local_addr,
        )
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn allocated_socket(
        &mut self,
        checklist_id: usize,
        component_id: usize,
        transport: TransportType,
        from: SocketAddr,
        to: SocketAddr,
        local_addr: Result<SocketAddr, StunError>,
        now: Instant,
    ) {
        if self.ice_lite {
            trace!("In ice lite mode, cannot accept an allocated socket. Ignoring");
            return;
        }
        let Some(checklist) = self
            .checklists
            .iter_mut()
            .find(|checklist| checklist.checklist_id == checklist_id)
        else {
            debug!("no checklist with id {checklist_id}");
            return;
        };

        debug!(
            "pending TURN TCP sockets: {:?}",
            checklist.turn.pending_turn_tcp_connect
        );
        if let Some(pending) = checklist
            .turn
            .pending_turn_tcp_connect
            .iter_mut()
            .find(|pending| {
                transport == TransportType::Tcp
                    && pending.turn_addr == to
                    && pending.turn_connect_id.is_some()
                    && !pending.allocated
            })
        {
            debug!("allocated TURN TCP socket");
            pending.allocated = true;
            let Some(client) = checklist.turn.turn_clients.iter_mut().find_map(|client| {
                if pending.turn_id == client.id {
                    Some(client)
                } else {
                    None
                }
            }) else {
                warn!("no TURN client for allocated socket");
                return;
            };
            let local_addr = local_addr.ok();
            client
                .client
                .allocated_tcp_socket(
                    pending.turn_connect_id.unwrap(),
                    Socket5Tuple {
                        transport: TransportType::Tcp,
                        from,
                        to,
                    },
                    pending.peer_addr,
                    local_addr,
                    now,
                )
                .unwrap();
            if let Some(local_addr) = local_addr {
                client.local_tcp_sockets.push(local_addr);
            }
            return;
        }
        // FIXME: handle TURN TCP connection construction

        if checklist
            .agents
            .find_agent_for_5tuple(TransportType::Tcp, from, to)
            .is_some()
        {
            panic!("Adding an agent with the same 5-tuple multiple times is not supported");
        }

        for check in checklist.pairs.pairs.iter_mut() {
            if check.pair.local.transport_type != TransportType::Tcp {
                continue;
            }
            if check.pair.remote.address != to {
                continue;
            }
            // FIXME: handle TURN TCP connection construction
            if from != check.pair.local.base_address {
                continue;
            }
            if check.stun_request.is_some() {
                continue;
            }
            if check.pair.local.component_id != component_id {
                continue;
            }
            if check.state != CandidatePairState::InProgress {
                continue;
            }
            trace!("found check with id {} to set agent", check.conncheck_id);
            match local_addr {
                Ok(local_addr) => {
                    let mut new_pair = check.pair.clone();
                    let agent = StunAgent::builder(transport, local_addr)
                        .remote_addr(check.pair.remote.address)
                        .build();
                    // FIXME: handle TURN TCP connection construction
                    new_pair.local.base_address = local_addr;
                    new_pair.local.address = local_addr;

                    let checklist_id = check.checklist_id;
                    let nominate = check.nominate;
                    let conncheck_id = check.conncheck_id;

                    // FIXME: TURN-TCP
                    let (agent_id, _agent_idx) = checklist.agents.add_agent(agent, None);

                    let mut new_check = ConnCheck::new(
                        checklist_id,
                        new_pair.clone(),
                        agent_id,
                        nominate,
                        self.controlling,
                        checklist.remote_credentials.clone(),
                    );
                    let is_triggered = checklist.pairs.is_triggered_check(conncheck_id);
                    new_check.set_state(CandidatePairState::Waiting);

                    checklist.pairs.remove_check(conncheck_id);

                    if is_triggered {
                        checklist.pairs.add_triggered(&new_check);
                    }
                    checklist.pairs.add_check(new_check);
                    checklist.dump_check_state();
                }
                Err(_e) => {
                    check.set_state(CandidatePairState::Failed);
                }
            }
            break;
        }
    }

    pub fn send_ignorable_error(&mut self, ignorable: RecvIgnorable) {
        trace!(
            "Sending ignorable error {:?} to {}",
            ignorable.reason, ignorable.to
        );
        let mut response = Message::builder(
            MessageType::from_class_method(MessageClass::Error, BINDING),
            ignorable.transaction_id,
            MessageWriteVec::new(),
        );
        let error = ErrorCode::builder(ErrorCode::UNAUTHORIZED).build().unwrap();
        response.add_attribute(&error).unwrap();
        if let Some(checklist) = self.mut_list(ignorable.checklist_id) {
            response = response_add_credentials(response, &mut checklist.stun_auth_local).unwrap();
        }
        self.pending_messages.push_back(CheckListSetPendingMessage {
            checklist_id: ignorable.checklist_id,
            agent_id: ignorable.agent_id,
            is_request: false,
            msg: response.finish(),
            to: ignorable.to,
            turn_id: ignorable.turn_id,
            consent_cid: None,
        });
    }

    pub fn close(&mut self, now: Instant) {
        for checklist_i in 0..self.checklists.len() {
            let checklist = &mut self.checklists[checklist_i];
            let checklist_id = checklist.checklist_id;
            // the checklist is going away so no local candidate can keep an agent alive.
            checklist.local_candidates.clear();
            let mut pairs = CheckPairs::default();
            core::mem::swap(&mut pairs, &mut checklist.pairs);
            for check in pairs.pairs {
                self.remove_check_resources(checklist_i, check, now);
            }
            let checklist = &mut self.checklists[checklist_i];
            let mut turn_clients = Vec::new();
            core::mem::swap(&mut turn_clients, &mut checklist.turn.turn_clients);
            for mut client in turn_clients {
                let _ = client.client.delete(now);
                checklist.turn.pending_delete_turn_clients.push(client);
            }
            for check_agent in checklist.agents.agents.drain(..) {
                let agent = check_agent.agent;
                match agent.transport() {
                    TransportType::Udp => {
                        self.pending_remove_sockets.push_back(CheckListSetSocket {
                            checklist_id,
                            component_id: 1, // FIXME
                            transport: agent.transport(),
                            local_addr: agent.local_addr(),
                            remote_addr: "0.0.0.0:0".parse().unwrap(),
                        });
                    }
                    TransportType::Tcp => {
                        let Some(remote_addr) = agent.remote_addr() else {
                            warn!(
                                "TCP STUN agent with local address {} has no remote address, not removing socket",
                                agent.local_addr()
                            );
                            continue;
                        };
                        self.pending_remove_sockets.push_back(CheckListSetSocket {
                            checklist_id,
                            component_id: 1, // FIXME
                            transport: agent.transport(),
                            local_addr: agent.local_addr(),
                            remote_addr,
                        });
                    }
                }
            }
            checklist.close();
        }
        self.closed = true;
    }

    /// The tie-breaker value used in ICE‑CONTROLLING/ICE‑CONTROLLED attributes.
    pub(crate) fn tie_breaker(&self) -> u64 {
        self.tie_breaker
    }

    /// Queue a consent-freshness Binding Request to be sent through the
    /// StunAgent that owns the connectivity state for `checklist_id`.
    pub(crate) fn add_consent_check(
        &mut self,
        local: Candidate,
        checklist_id: usize,
        component_id: usize,
        msg: Vec<u8>,
        to: SocketAddr,
    ) {
        let Some(checklist) = self
            .checklists
            .iter_mut()
            .find(|cl| cl.checklist_id == checklist_id)
        else {
            return;
        };

        let (agent_id, _) = checklist.agents.find_or_create_agent(&local, to, None);

        self.pending_messages
            .push_front(CheckListSetPendingMessage {
                checklist_id,
                agent_id,
                is_request: true,
                msg,
                turn_id: None,
                to,
                consent_cid: Some(component_id),
            });
    }

    /// Mark local consent as revoked for the given checklist/component.
    /// Incoming Binding Requests from the peer will be answered with
    /// 403 Forbidden.
    pub(crate) fn revoke_local_consent(&mut self, checklist_id: usize, component_id: usize) {
        let key = (checklist_id, component_id);

        if !self.local_consent_revoked.contains(&key) {
            self.local_consent_revoked.push(key);
        }
    }

    /// Check whether local consent is revoked for given checklist/component.
    pub(crate) fn is_local_consent_revoked(
        &self,
        checklist_id: usize,
        component_id: usize,
    ) -> bool {
        self.local_consent_revoked
            .contains(&(checklist_id, component_id))
    }
}

/// Return values for polling a set of checklists.
#[derive(Debug)]
pub enum CheckListSetPollRet {
    /// The check lists are closed for any processing.
    Closed,
    /// Allocate a socket using the specified network 5-tuple.  Report success
    /// or failure with `allocated_socket()`.
    AllocateSocket {
        checklist_id: usize,
        component_id: usize,
        transport: TransportType,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    },
    /// Remove a socket using the specified network 5-tuple. The socket will not be referenced
    /// further.
    RemoveSocket {
        checklist_id: usize,
        component_id: usize,
        transport: TransportType,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    },
    /// Wait until the specified time has passed.  Receiving handled data may cause a different
    /// value to be returned from `poll()`
    WaitUntil(Instant),
    /// An event has occured
    Event {
        checklist_id: usize,
        event: ConnCheckEvent,
    },
    /// The set has completed all operations and has either succeeded or failed.  Further progress
    /// will not be made.
    Completed,
}

#[derive(Debug)]
pub struct CheckListSetTransmit {
    pub checklist_id: usize,
    pub transmit: Transmit<Box<[u8]>>,
}

#[derive(Debug)]
struct CheckListSetPendingMessage {
    checklist_id: usize,
    agent_id: StunAgentId,
    is_request: bool,
    msg: Vec<u8>,
    turn_id: Option<(StunAgentId, SocketAddr)>,
    to: SocketAddr,
    consent_cid: Option<usize>,
}

#[derive(Debug)]
struct CheckListSetSocket {
    checklist_id: usize,
    component_id: usize,
    transport: TransportType,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl CheckListSetSocket {
    fn into_allocate(self) -> CheckListSetPollRet {
        CheckListSetPollRet::AllocateSocket {
            checklist_id: self.checklist_id,
            component_id: self.component_id,
            transport: self.transport,
            local_addr: self.local_addr,
            remote_addr: self.remote_addr,
        }
    }

    fn into_remove(self) -> CheckListSetPollRet {
        CheckListSetPollRet::RemoveSocket {
            checklist_id: self.checklist_id,
            component_id: self.component_id,
            transport: self.transport,
            local_addr: self.local_addr,
            remote_addr: self.remote_addr,
        }
    }
}

#[derive(Debug)]
pub struct PendingRecv {
    pub component_id: usize,
    pub data: Vec<u8>,
}

fn pair_tcp_type(local: TcpType) -> TcpType {
    match local {
        TcpType::Active => TcpType::Passive,
        TcpType::Passive => TcpType::Active,
        TcpType::So => TcpType::So,
    }
}

fn pair_construct_valid(pair: &CandidatePair, mapped_address: SocketAddr) -> CandidatePair {
    let mut local = pair.local.clone();
    local.address = mapped_address;
    CandidatePair {
        local,
        remote: pair.remote.clone(),
    }
}

// can the local candidate pair with 'remote' in any way
fn candidate_can_pair_with(local: &Candidate, remote: &Candidate) -> bool {
    debug!("local: {local:?}");
    debug!("remote: {remote:?}");
    if local.transport_type == TransportType::Tcp
        && remote.transport_type == TransportType::Tcp
        && (local.tcp_type.is_none()
            || remote.tcp_type.is_none()
            || pair_tcp_type(local.tcp_type.unwrap()) != remote.tcp_type.unwrap())
    {
        return false;
    }
    local.transport_type == remote.transport_type
        && local.component_id == remote.component_id
        && local.base_address.is_ipv4() == remote.address.is_ipv4()
        && local.base_address.is_ipv6() == remote.address.is_ipv6()
}

fn validate_username(
    username: Username,
    local_credentials: &Credentials,
    remote_credentials: Option<&Credentials>,
) -> Result<(), IgnorableReason> {
    let username = username.username();
    if !username.starts_with(&local_credentials.ufrag) {
        debug!("binding request failed username validation, local user incorrect");
        return Err(IgnorableReason::WrongLocalUsername);
    }
    let local_ufrag_len = local_credentials.ufrag.len();
    if username
        .get(local_ufrag_len..local_ufrag_len + 1)
        .is_some_and(|c| c != ":")
    {
        debug!("binding request failed username validation, local user length incorrect");
        return Err(IgnorableReason::WrongLocalUsername);
    }
    let Some(remote_credentials) = remote_credentials else {
        return Ok(());
    };
    if username[local_ufrag_len + 1..] != remote_credentials.ufrag {
        debug!(
            "binding request failed username validation, remote user {} != {}",
            &username[local_ufrag_len + 1..],
            remote_credentials.ufrag
        );
        return Err(IgnorableReason::WrongRemoteUsername);
    }
    Ok(())
}

pub(crate) fn transmit_send<T: AsRef<[u8]>>(transport: TransportType, data: T) -> Box<[u8]> {
    match transport {
        TransportType::Udp => data.as_ref().into(),
        TransportType::Tcp => {
            let len = data.as_ref().len();
            let mut ret = Vec::with_capacity(2 + len);
            ret.resize(2, 0);
            BigEndian::write_u16(&mut ret, len as u16);
            ret.extend_from_slice(data.as_ref());
            ret.into_boxed_slice()
        }
    }
}

pub(crate) fn transmit_send_build_unframed<T: DelayedTransmitBuild + core::fmt::Debug>(
    transmit: TransmitBuild<T>,
) -> Transmit<Box<[u8]>> {
    Transmit::new(
        transmit.data.build().into_boxed_slice(),
        transmit.transport,
        transmit.from,
        transmit.to,
    )
}

fn transmit_send_unframed(transmit: Transmit<Data<'_>>) -> Transmit<Box<[u8]>> {
    transmit.reinterpret_data(|data| match data {
        Data::Owned(owned) => owned.take(),
        Data::Borrowed(borrowed) => borrowed.take().into(),
    })
}

fn new_agent(transport: TransportType, local: SocketAddr, remote: SocketAddr) -> StunAgent {
    let mut agent = StunAgent::builder(transport, local);
    if transport == TransportType::Tcp {
        agent = agent.remote_addr(remote);
    }
    agent.build()
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::vec;

    use tracing::error;
    use turn_client_proto::{
        tcp::TurnClientTcp,
        types::{
            TurnCredentials,
            attribute::{Data as TurnData, XorPeerAddress},
            message::{ALLOCATE, CHANNEL_BIND, CONNECT, CONNECTION_BIND, CREATE_PERMISSION, DATA},
        },
        udp::TurnClientUdp,
    };
    use turn_server_proto::api::{TurnServerApi, TurnServerPollRet};
    use turn_server_proto::server::TurnServer;

    use super::*;
    use crate::candidate::*;

    #[test]
    fn nominate_eq_bool() {
        let _log = crate::tests::test_init_log();
        assert!(Nominate::DontCare.eq(&true));
        assert!(Nominate::DontCare.eq(&false));
        assert!(Nominate::True.eq(&true));
        assert!(Nominate::False.eq(&false));
        assert!(!Nominate::False.eq(&true));
        assert!(!Nominate::True.eq(&false));
    }

    #[test]
    fn nominate_eq_nominate() {
        let _log = crate::tests::test_init_log();
        assert!(Nominate::DontCare.eq(&Nominate::DontCare));
        assert!(Nominate::DontCare.eq(&Nominate::True));
        assert!(Nominate::DontCare.eq(&Nominate::False));
        assert!(Nominate::True.eq(&Nominate::DontCare));
        assert!(Nominate::False.eq(&Nominate::DontCare));
        assert!(Nominate::True.eq(&Nominate::True));
        assert!(Nominate::False.eq(&Nominate::False));
        assert!(!Nominate::True.eq(&Nominate::False));
        assert!(!Nominate::False.eq(&Nominate::True));
    }

    #[test]
    fn candidate_pair_ordering() {
        assert!(
            CandidatePairState::Failed
                .cmp_progression(&CandidatePairState::Failed)
                .is_eq()
        );
        assert!(
            CandidatePairState::Failed
                .cmp_progression(&CandidatePairState::Frozen)
                .is_lt()
        );
        assert!(
            CandidatePairState::Failed
                .cmp_progression(&CandidatePairState::Waiting)
                .is_lt()
        );
        assert!(
            CandidatePairState::Failed
                .cmp_progression(&CandidatePairState::InProgress)
                .is_lt()
        );
        assert!(
            CandidatePairState::Failed
                .cmp_progression(&CandidatePairState::Succeeded)
                .is_lt()
        );

        assert!(
            CandidatePairState::Frozen
                .cmp_progression(&CandidatePairState::Failed)
                .is_gt()
        );
        assert!(
            CandidatePairState::Frozen
                .cmp_progression(&CandidatePairState::Frozen)
                .is_eq()
        );
        assert!(
            CandidatePairState::Frozen
                .cmp_progression(&CandidatePairState::Waiting)
                .is_lt()
        );
        assert!(
            CandidatePairState::Frozen
                .cmp_progression(&CandidatePairState::InProgress)
                .is_lt()
        );
        assert!(
            CandidatePairState::Frozen
                .cmp_progression(&CandidatePairState::Succeeded)
                .is_lt()
        );

        assert!(
            CandidatePairState::Waiting
                .cmp_progression(&CandidatePairState::Failed)
                .is_gt()
        );
        assert!(
            CandidatePairState::Waiting
                .cmp_progression(&CandidatePairState::Frozen)
                .is_gt()
        );
        assert!(
            CandidatePairState::Waiting
                .cmp_progression(&CandidatePairState::Waiting)
                .is_eq()
        );
        assert!(
            CandidatePairState::Waiting
                .cmp_progression(&CandidatePairState::InProgress)
                .is_lt()
        );
        assert!(
            CandidatePairState::Waiting
                .cmp_progression(&CandidatePairState::Succeeded)
                .is_lt()
        );

        assert!(
            CandidatePairState::InProgress
                .cmp_progression(&CandidatePairState::Failed)
                .is_gt()
        );
        assert!(
            CandidatePairState::InProgress
                .cmp_progression(&CandidatePairState::Frozen)
                .is_gt()
        );
        assert!(
            CandidatePairState::InProgress
                .cmp_progression(&CandidatePairState::Waiting)
                .is_gt()
        );
        assert!(
            CandidatePairState::InProgress
                .cmp_progression(&CandidatePairState::InProgress)
                .is_eq()
        );
        assert!(
            CandidatePairState::InProgress
                .cmp_progression(&CandidatePairState::Succeeded)
                .is_lt()
        );

        assert!(
            CandidatePairState::Succeeded
                .cmp_progression(&CandidatePairState::Failed)
                .is_gt()
        );
        assert!(
            CandidatePairState::Succeeded
                .cmp_progression(&CandidatePairState::Frozen)
                .is_gt()
        );
        assert!(
            CandidatePairState::Succeeded
                .cmp_progression(&CandidatePairState::Waiting)
                .is_gt()
        );
        assert!(
            CandidatePairState::Succeeded
                .cmp_progression(&CandidatePairState::InProgress)
                .is_gt()
        );
        assert!(
            CandidatePairState::Succeeded
                .cmp_progression(&CandidatePairState::Succeeded)
                .is_eq()
        );
    }

    #[derive(Debug)]
    struct Peer {
        candidate: Candidate,
        local_credentials: Option<Credentials>,
        remote_credentials: Option<Credentials>,
    }

    impl Peer {
        fn default() -> Self {
            Peer::builder().build()
        }

        fn builder() -> PeerBuilder {
            PeerBuilder::default()
        }

        fn stun_agent_with_remote(
            &self,
            remote_addr: SocketAddr,
        ) -> (StunAgent, ShortTermAuth, ShortTermAuth) {
            let mut agent =
                StunAgent::builder(self.candidate.transport_type, self.candidate.base_address);
            if self.candidate.transport_type == TransportType::Tcp {
                agent = agent.remote_addr(remote_addr)
            }
            let agent = agent.build();
            let mut local_auth = ShortTermAuth::new();
            let mut remote_auth = ShortTermAuth::new();
            self.configure_stun_auth(&mut local_auth, &mut remote_auth);
            (agent, local_auth, remote_auth)
        }

        fn stun_agent(&self) -> (StunAgent, ShortTermAuth, ShortTermAuth) {
            if self.candidate.transport_type == TransportType::Tcp {
                unreachable!();
            }
            let agent =
                StunAgent::builder(self.candidate.transport_type, self.candidate.base_address);
            let agent = agent.build();
            let mut local_auth = ShortTermAuth::new();
            let mut remote_auth = ShortTermAuth::new();
            self.configure_stun_auth(&mut local_auth, &mut remote_auth);
            (agent, local_auth, remote_auth)
        }

        fn configure_stun_auth(
            &self,
            local_auth: &mut ShortTermAuth,
            remote_auth: &mut ShortTermAuth,
        ) {
            let local_credentials = self
                .local_credentials
                .clone()
                .unwrap_or_else(|| Credentials::new(String::from("user"), String::from("pass")));
            local_auth.set_credentials(local_credentials.into(), IntegrityAlgorithm::Sha1);
            if let Some(remote_credentials) = self.remote_credentials.as_ref() {
                remote_auth
                    .set_credentials(remote_credentials.clone().into(), IntegrityAlgorithm::Sha1);
            }
        }
    }

    #[derive(Debug, Default)]
    struct PeerBuilder {
        foundation: Option<String>,
        local_credentials: Option<Credentials>,
        remote_credentials: Option<Credentials>,
        component_id: Option<usize>,
        priority: Option<u32>,
        transport: Option<TransportType>,
        local_addr: Option<SocketAddr>,
        candidate: Option<Candidate>,
        tcp_type: Option<TcpType>,
    }

    impl PeerBuilder {
        fn foundation(mut self, foundation: &str) -> Self {
            self.foundation = Some(foundation.to_owned());
            self
        }

        fn local_credentials(mut self, credentials: Credentials) -> Self {
            self.local_credentials = Some(credentials);
            self
        }

        fn remote_credentials(mut self, credentials: Credentials) -> Self {
            self.remote_credentials = Some(credentials);
            self
        }

        fn component_id(mut self, component_id: usize) -> Self {
            self.component_id = Some(component_id);
            self
        }

        fn priority(mut self, priority: u32) -> Self {
            self.priority = Some(priority);
            self
        }

        fn transport(mut self, transport: TransportType) -> Self {
            self.transport = Some(transport);
            self
        }

        fn tcp_type(mut self, tcp_type: TcpType) -> Self {
            self.tcp_type = Some(tcp_type);
            self
        }

        fn local_addr(mut self, addr: SocketAddr) -> Self {
            self.local_addr = Some(addr);
            self
        }

        fn build(self) -> Peer {
            let addr = self.candidate.as_ref().map(|c| c.base_address).unwrap_or(
                self.local_addr
                    .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()),
            );
            let ttype = self
                .candidate
                .as_ref()
                .map(|c| c.transport_type)
                .unwrap_or(self.transport.unwrap_or(TransportType::Udp));

            let tcp_type = match ttype {
                TransportType::Udp => {
                    assert!(self.tcp_type.is_none());
                    None
                }
                TransportType::Tcp => Some(self.tcp_type.unwrap_or(TcpType::Passive)),
            };

            if let Some(candidate) = &self.candidate {
                if let Some(component_id) = self.component_id {
                    if component_id != candidate.component_id {
                        panic!("mismatched component ids");
                    }
                }
                if let Some(foundation) = self.foundation.clone() {
                    if foundation != candidate.foundation {
                        panic!("mismatched foundations");
                    }
                }
            }
            let candidate = self.candidate.unwrap_or_else(|| {
                let mut builder = Candidate::builder(
                    self.component_id.unwrap_or(1),
                    CandidateType::Host,
                    ttype,
                    &self.foundation.unwrap_or(String::from("0")),
                    addr,
                );
                if let Some(priority) = self.priority {
                    builder = builder.priority(priority);
                }
                if let Some(tcp_type) = tcp_type {
                    builder = builder.tcp_type(tcp_type);
                }
                builder.build()
            });

            Peer {
                candidate,
                local_credentials: self.local_credentials,
                remote_credentials: self.remote_credentials,
            }
        }
    }

    #[test]
    fn get_candidates() {
        let _log = crate::tests::test_init_log();
        let mut set = ConnCheckListSet::builder(0, true).build();
        let list = set.new_list();
        let list = set.mut_list(list).unwrap();
        list.add_component(1);

        let local = Peer::default();
        let remote = Peer::default();

        list.add_local_candidate(local.candidate.clone());
        list.add_remote_candidate(remote.candidate.clone());

        // The candidate list is only what we put in
        let mut locals = list.local_candidates();
        assert_eq!(locals.next(), Some(&local.candidate));
        assert_eq!(locals.next(), None);
        let remotes = list.remote_candidates();
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0], remote.candidate);
    }

    #[test]
    fn nominated_pairs_have_their_own_component_ids() {
        let _log = crate::tests::test_init_log();
        for transport in [TransportType::Udp, TransportType::Tcp] {
            for ice_lite in [false, true] {
                for order in [[1, 2], [2, 1]] {
                    let mut set = ConnCheckListSet::builder(0, false)
                        .ice_lite(ice_lite)
                        .build();
                    let checklist_id = set.new_list();
                    let list = set.mut_list(checklist_id).unwrap();
                    list.add_component(1);
                    list.add_component(2);
                    let local_credentials = Credentials::new("luser".into(), "lpass".into());
                    let remote_credentials = Credentials::new("ruser".into(), "rpass".into());
                    list.set_local_credentials(local_credentials.clone());
                    list.set_remote_credentials(remote_credentials.clone());
                    let peers = order.map(|component_id| {
                        let local = Peer::builder()
                            .component_id(component_id)
                            .transport(transport)
                            .local_credentials(local_credentials.clone())
                            .remote_credentials(remote_credentials.clone())
                            .local_addr(SocketAddr::from(([127, 0, 0, 1], component_id as u16)))
                            .build();
                        let mut remote = Peer::builder()
                            .component_id(component_id)
                            .transport(transport)
                            .local_credentials(remote_credentials.clone())
                            .remote_credentials(local_credentials.clone())
                            .local_addr(SocketAddr::from(([127, 0, 0, 2], component_id as u16)));
                        if transport == TransportType::Tcp {
                            remote = remote.tcp_type(TcpType::Active);
                        }
                        let remote = remote.build();
                        assert!(list.add_local_candidate(local.candidate.clone()));
                        list.add_remote_candidate(remote.candidate.clone());
                        (local, remote)
                    });
                    let mut now = Instant::ZERO;
                    for (local, remote) in &peers {
                        let component_id = local.candidate.component_id;
                        let (mut remote_agent, remote_auth, mut local_auth) =
                            remote.stun_agent_with_remote(local.candidate.address);
                        let request = remote_generate_check(
                            remote,
                            &mut remote_agent,
                            local.candidate.address,
                            true,
                            true,
                            now,
                        )
                        .reinterpret_data(|data| transmit_send(transport, data));
                        assert!(
                            set.incoming_data(checklist_id, component_id, request, now, &mut None)
                                .handled
                        );
                        let response = set.poll_transmit(now).unwrap();
                        assert_eq!(response.checklist_id, checklist_id);
                        assert_eq!(response.transmit.from, local.candidate.address);
                        assert_eq!(response.transmit.to, remote.candidate.address);
                        let offset = if transport == TransportType::Tcp {
                            2
                        } else {
                            0
                        };
                        let response =
                            Message::from_bytes(&response.transmit.data[offset..]).unwrap();
                        assert!(response.has_class(MessageClass::Success));
                        assert_eq!(
                            local_auth.validate_incoming_message(&response).unwrap(),
                            Some(IntegrityAlgorithm::Sha1)
                        );
                        assert!(remote_agent.handle_stun_message_with_time(
                            &response,
                            local.candidate.address,
                            now
                        ));

                        if !ice_lite {
                            now = wait_advance(&mut set, now);
                            let CheckListSetPollRet::Event {
                                checklist_id: id,
                                event:
                                    ConnCheckEvent::ComponentState(
                                        cid,
                                        ComponentConnectionState::Connecting,
                                    ),
                            } = set.poll(now)
                            else {
                                unreachable!();
                            };
                            assert_eq!((id, cid), (checklist_id, component_id));
                            let check = set.poll_transmit(now).unwrap();
                            assert_eq!(check.checklist_id, checklist_id);
                            assert_eq!(check.transmit.from, local.candidate.address);
                            assert_eq!(check.transmit.to, remote.candidate.address);
                            let response = reply_to_conncheck(
                                &mut remote_agent,
                                &remote_auth,
                                &remote_credentials,
                                &local_credentials,
                                check.transmit,
                                None,
                                None,
                                now,
                            )
                            .unwrap();
                            assert!(
                                set.incoming_data(
                                    checklist_id,
                                    component_id,
                                    response,
                                    now,
                                    &mut None,
                                )
                                .handled
                            );
                            let Some(ConnCheckEvent::ComponentState(
                                cid,
                                ComponentConnectionState::Connected,
                            )) = set.mut_list(checklist_id).unwrap().poll_event()
                            else {
                                unreachable!();
                            };
                            assert_eq!(cid, component_id);
                        }
                        if component_id == order[0] {
                            let list = set.mut_list(checklist_id).unwrap();
                            assert_eq!(list.state(), CheckListState::Running);
                            assert!(list.poll_event().is_none());
                            let CheckListSetPollRet::WaitUntil(next) = set.poll(now) else {
                                unreachable!();
                            };
                            assert_eq!(next, now + Duration::from_millis(50));
                            now = next;
                        }
                    }

                    let list = set.mut_list(checklist_id).unwrap();
                    assert_eq!(list.state(), CheckListState::Completed);
                    for (local, remote) in &peers {
                        let pair =
                            CandidatePair::new(local.candidate.clone(), remote.candidate.clone());
                        let component_id = pair.local.component_id;
                        let Some(ConnCheckEvent::SelectedPair(id, selected)) = list.poll_event()
                        else {
                            unreachable!();
                        };
                        assert_eq!(id, component_id);
                        assert_eq!(selected.candidate_pair(), &pair);
                        assert_eq!(selected.candidate_pair().remote.component_id, id);
                        let Some(ConnCheckEvent::ComponentState(
                            id,
                            ComponentConnectionState::Completed,
                        )) = list.poll_event()
                        else {
                            unreachable!();
                        };
                        assert_eq!(id, component_id);
                    }
                    assert!(list.poll_event().is_none());
                    assert!(matches!(set.poll(now), CheckListSetPollRet::Completed));
                    assert!(matches!(set.poll(now), CheckListSetPollRet::WaitUntil(_)));
                }
            }
        }
    }

    // simplified version of ConnCheckList handle_binding_request that doesn't
    // update any state like ConnCheckList or even do peer-reflexive candidate
    // things
    fn handle_binding_request(
        local_auth: &ShortTermAuth,
        local_credentials: &Credentials,
        remote_credentials: &Credentials,
        msg: &Message,
        from: SocketAddr,
        error_response: Option<u16>,
        response_address: Option<SocketAddr>,
    ) -> Result<Vec<u8>, StunError> {
        let local_stun_credentials = local_auth.credentials().unwrap().0.clone();

        if let Some(error_msg) = Message::check_attribute_types(
            msg,
            &[
                Username::TYPE,
                Fingerprint::TYPE,
                MessageIntegrity::TYPE,
                IceControlled::TYPE,
                IceControlling::TYPE,
                Priority::TYPE,
                UseCandidate::TYPE,
            ],
            &[
                Username::TYPE,
                Fingerprint::TYPE,
                MessageIntegrity::TYPE,
                Priority::TYPE,
            ],
            MessageWriteVec::new(),
        ) {
            // failure -> send error response
            return Ok(error_msg.finish());
        }

        if msg
            .validate_integrity(&local_stun_credentials.clone().into())
            .is_err()
        {
            let code = ErrorCode::builder(ErrorCode::UNAUTHORIZED).build().unwrap();
            let mut response = Message::builder_error(msg, MessageWriteVec::new());
            response.add_attribute(&code).unwrap();
            return Ok(response.finish());
        }

        let ice_controlling = msg.attribute::<IceControlling>();
        let ice_controlled = msg.attribute::<IceControlled>();
        let username = msg.attribute::<Username>();
        let valid_username = username
            .map_or(Err(IgnorableReason::IntegrityFailure), |username| {
                validate_username(username, local_credentials, Some(remote_credentials))
            })
            .map_or(false, |_| true);

        let mut response = if ice_controlling.is_err() && ice_controlled.is_err() {
            warn!("missing ice controlled/controlling attribute");
            let mut response = Message::builder_error(msg, MessageWriteVec::new());
            let error = ErrorCode::builder(ErrorCode::BAD_REQUEST).build()?;
            response.add_attribute(&error)?;
            response
        } else if !valid_username {
            let mut response = Message::builder_error(msg, MessageWriteVec::new());
            let error = ErrorCode::builder(ErrorCode::UNAUTHORIZED).build()?;
            response.add_attribute(&error)?;
            response
        } else if let Some(error_code) = error_response {
            info!("responding with error {}", error_code);
            let mut response = Message::builder_error(msg, MessageWriteVec::new());
            let error = ErrorCode::builder(error_code).build()?;
            response.add_attribute(&error)?;
            response
        } else {
            let mut response = Message::builder_success(msg, MessageWriteVec::new());
            let xor_addr =
                XorMappedAddress::new(response_address.unwrap_or(from), msg.transaction_id());
            response.add_attribute(&xor_addr).unwrap();
            response
        };
        response.add_message_integrity(&local_stun_credentials.into(), IntegrityAlgorithm::Sha1)?;
        response.add_fingerprint()?;
        Ok(response.finish())
    }

    #[allow(clippy::too_many_arguments)]
    fn reply_to_conncheck<T: AsRef<[u8]>>(
        agent: &mut StunAgent,
        auth: &ShortTermAuth,
        local_credentials: &Credentials,
        remote_credentials: &Credentials,
        transmit: Transmit<T>,
        error_response: Option<u16>,
        response_address: Option<SocketAddr>,
        now: Instant,
    ) -> Option<Transmit<Box<[u8]>>> {
        let offset = match transmit.transport {
            TransportType::Udp => 0,
            TransportType::Tcp => 2,
        };
        trace!("data: {:x?}", transmit.data.as_ref());
        match Message::from_bytes(&transmit.data.as_ref()[offset..]) {
            Err(e) => error!("error parsing STUN message {e:?}"),
            Ok(msg) => {
                debug!("received {} -> {}: {}", transmit.from, transmit.to, msg);
                if msg.has_class(MessageClass::Request) && msg.has_method(BINDING) {
                    let transmit = agent
                        .send(
                            handle_binding_request(
                                auth,
                                local_credentials,
                                remote_credentials,
                                &msg,
                                transmit.from,
                                error_response,
                                response_address,
                            )
                            .unwrap(),
                            transmit.from,
                            now,
                        )
                        .unwrap();
                    let transport = transmit.transport;
                    return Some(transmit.reinterpret_data(|data| transmit_send(transport, data)));
                }
            }
        }
        None
    }

    #[test]
    fn conncheck_list_transmit() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let CheckListSetPollRet::WaitUntil(_) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
        let Some(CheckListSetTransmit {
            checklist_id: _,
            transmit,
        }) = state.local.checklist_set.poll_transmit(now)
        else {
            unreachable!()
        };
        assert_eq!(
            transmit.transport,
            state.local.peer.candidate.transport_type
        );
        assert_eq!(transmit.from, state.local.peer.candidate.base_address);
        assert_eq!(transmit.to, state.remote.candidate.base_address);
        state.local_list().dump_check_state();
    }

    fn assert_list_contains_checks(list: &mut ConnCheckList, pairs: Vec<&CandidatePair>) {
        list.dump_check_state();
        trace!("pairs  {:?}", pairs);

        for (pair, check) in pairs.into_iter().zip(list.pairs.pairs.iter()) {
            assert_eq!(&check.pair, pair);
        }
    }

    #[test]
    fn checklist_generate_checks() {
        let _log = crate::tests::test_init_log();
        let mut set = ConnCheckListSet::builder(0, true).build();
        let list = set.new_list();
        let list = set.mut_list(list).unwrap();
        list.add_component(1);
        list.add_component(2);
        let local1_removed = Peer::builder()
            .priority(1)
            .local_addr("127.0.0.1:1".parse().unwrap())
            .build();
        let local1 = Peer::builder()
            .priority(100)
            .local_addr("127.0.0.1:100".parse().unwrap())
            .build();
        let local1_ignored2 = Peer::builder()
            .priority(99)
            .local_addr("127.0.0.1:100".parse().unwrap())
            .build();
        let remote1 = Peer::builder()
            .priority(2)
            .local_addr("127.0.0.1:2".parse().unwrap())
            .build();
        let local2 = Peer::builder()
            .component_id(2)
            .priority(4)
            .local_addr("127.0.0.2:3".parse().unwrap())
            .build();
        let remote2 = Peer::builder()
            .component_id(2)
            .priority(6)
            .local_addr("127.0.0.2:4".parse().unwrap())
            .build();
        let local3 = Peer::builder()
            .priority(10)
            .local_addr("127.0.0.3:5".parse().unwrap())
            .build();
        let remote3 = Peer::builder()
            .priority(15)
            .local_addr("127.0.0.3:6".parse().unwrap())
            .build();

        assert!(list.add_local_candidate(local1_removed.candidate.clone()));
        assert!(list.add_local_candidate(local1.candidate.clone()));
        assert!(!list.add_local_candidate(local1_ignored2.candidate.clone()));
        list.add_remote_candidate(remote1.candidate.clone());
        assert!(list.add_local_candidate(local2.candidate.clone()));
        list.add_remote_candidate(remote2.candidate.clone());
        assert!(list.add_local_candidate(local3.candidate.clone()));
        list.add_remote_candidate(remote3.candidate.clone());

        let pair1 = CandidatePair::new(local1.candidate.clone(), remote3.candidate.clone());
        let pair2 = CandidatePair::new(local3.candidate.clone(), remote3.candidate);
        let pair3 = CandidatePair::new(local2.candidate, remote2.candidate);
        let pair4 = CandidatePair::new(local1.candidate, remote1.candidate.clone());
        let pair5 = CandidatePair::new(local3.candidate, remote1.candidate);
        assert_list_contains_checks(list, vec![&pair1, &pair2, &pair3, &pair4, &pair5]);
    }

    #[test]
    fn checklists_initial_thaw() {
        let _log = crate::tests::test_init_log();
        let mut set = ConnCheckListSet::builder(0, true).build();
        let list1_id = set.new_list();
        let list2_id = set.new_list();
        let now = Instant::ZERO;

        set.mut_list(list1_id)
            .unwrap()
            .set_remote_credentials(generate_random_credentials());
        set.mut_list(list2_id)
            .unwrap()
            .set_remote_credentials(generate_random_credentials());

        let local1 = Peer::builder()
            .foundation("0")
            .priority(1)
            .local_addr("127.0.0.1:1".parse().unwrap())
            .build();
        let remote1 = Peer::builder()
            .foundation("0")
            .priority(2)
            .local_addr("127.0.0.1:2".parse().unwrap())
            .build();
        let local2 = Peer::builder()
            .foundation("0")
            .priority(3)
            .local_addr("127.0.0.2:3".parse().unwrap())
            .build();
        let remote2 = Peer::builder()
            .foundation("0")
            .priority(4)
            .local_addr("127.0.0.2:4".parse().unwrap())
            .build();
        let local3 = Peer::builder()
            .foundation("1")
            .priority(7)
            .local_addr("127.0.0.3:5".parse().unwrap())
            .build();
        let remote3 = Peer::builder()
            .foundation("1")
            .priority(10)
            .local_addr("127.0.0.3:6".parse().unwrap())
            .build();

        // generated pairs
        let pair1 = CandidatePair::new(local1.candidate.clone(), remote1.candidate.clone());
        let pair2 = CandidatePair::new(local3.candidate.clone(), remote3.candidate.clone());
        let pair3 = CandidatePair::new(local3.candidate.clone(), remote2.candidate.clone());
        let pair4 = CandidatePair::new(local2.candidate.clone(), remote3.candidate.clone());
        let pair5 = CandidatePair::new(local2.candidate.clone(), remote2.candidate.clone());

        let list1 = set.mut_list(list1_id).unwrap();
        list1.add_component(1);
        list1.add_local_candidate(local1.candidate.clone());
        list1.add_remote_candidate(remote1.candidate.clone());

        assert_list_contains_checks(list1, vec![&pair1]);

        let list2 = set.mut_list(list2_id).unwrap();
        list2.add_component(1);
        list2.add_local_candidate(local2.candidate.clone());
        list2.add_remote_candidate(remote2.candidate.clone());
        list2.add_local_candidate(local3.candidate.clone());
        list2.add_remote_candidate(remote3.candidate.clone());

        assert_list_contains_checks(list2, vec![&pair2, &pair3, &pair4, &pair5]);

        // thaw the first checklist with only a single pair will unfreeze that pair
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = set.poll(now)
        else {
            unreachable!();
        };

        set.poll_transmit(now).unwrap();

        let list2 = set.mut_list(list2_id).unwrap();
        list2.dump_check_state();
        let check2 = list2
            .pairs
            .matching_check(&pair2, Nominate::DontCare)
            .unwrap();
        assert_eq!(check2.pair, pair2);
        assert_eq!(check2.state(), CandidatePairState::InProgress);
        let check3 = list2
            .pairs
            .matching_check(&pair3, Nominate::DontCare)
            .unwrap();
        assert_eq!(check3.pair, pair3);
        assert_eq!(check3.state(), CandidatePairState::Waiting);
        let check4 = list2
            .pairs
            .matching_check(&pair4, Nominate::DontCare)
            .unwrap();
        assert_eq!(check4.pair, pair4);
        assert_eq!(check4.state(), CandidatePairState::Waiting);
        let check5 = list2
            .pairs
            .matching_check(&pair5, Nominate::DontCare)
            .unwrap();
        assert_eq!(check5.pair, pair5);
        assert_eq!(check5.state(), CandidatePairState::Frozen);

        let list1 = set.mut_list(list1_id).unwrap();
        list1.dump_check_state();
        let check1 = list1
            .pairs
            .matching_check(&pair1, Nominate::DontCare)
            .unwrap();
        assert_eq!(check1.pair, pair1);
        assert_eq!(check1.state(), CandidatePairState::Waiting);

        // thaw the second checklist with 2*2 pairs will unfreeze only the foundations not
        // unfrozen by the first checklist, which means unfreezing 3 pairs
        let now = wait_advance(&mut set, now);
        let CheckListSetPollRet::WaitUntil(_) = set.poll(now) else {
            unreachable!();
        };
        set.poll_transmit(now).unwrap();

        let list1 = set.mut_list(list1_id).unwrap();
        list1.dump_check_state();
        let check1 = list1
            .pairs
            .matching_check(&pair1, Nominate::DontCare)
            .unwrap();
        assert_eq!(check1.pair, pair1);
        assert_eq!(check1.state(), CandidatePairState::Waiting);

        let list2 = set.mut_list(list2_id).unwrap();
        list2.dump_check_state();
        let check2 = list2
            .pairs
            .matching_check(&pair2, Nominate::DontCare)
            .unwrap();
        assert_eq!(check2.pair, pair2);
        assert_eq!(check2.state(), CandidatePairState::InProgress);
        let check3 = list2
            .pairs
            .matching_check(&pair3, Nominate::DontCare)
            .unwrap();
        assert_eq!(check3.pair, pair3);
        assert_eq!(check3.state(), CandidatePairState::InProgress);
        let check4 = list2
            .pairs
            .matching_check(&pair4, Nominate::DontCare)
            .unwrap();
        assert_eq!(check4.pair, pair4);
        assert_eq!(check4.state(), CandidatePairState::Waiting);
        let check5 = list2
            .pairs
            .matching_check(&pair5, Nominate::DontCare)
            .unwrap();
        assert_eq!(check5.pair, pair5);
        assert_eq!(check5.state(), CandidatePairState::Frozen);
    }

    #[derive(Debug)]
    struct FineControlPeer {
        component_id: usize,
        peer: Peer,
        checklist_set: ConnCheckListSet,
        checklist_id: usize,
    }

    #[derive(Debug)]
    struct FineControl {
        local: FineControlPeer,
        remote: Peer,
    }

    struct FineControlBuilder {
        ice_lite: bool,
        trickle_ice: bool,
        controlling: bool,
        set_remote_credentials: bool,
        local_peer_builder: PeerBuilder,
        remote_peer_builder: PeerBuilder,
    }

    impl Default for FineControlBuilder {
        fn default() -> Self {
            let local_credentials = Credentials::new("luser".into(), "lpass".into());
            let remote_credentials = Credentials::new("ruser".into(), "rpass".into());
            Self {
                ice_lite: false,
                trickle_ice: false,
                controlling: true,
                set_remote_credentials: true,
                local_peer_builder: Peer::builder()
                    .foundation("0")
                    .local_credentials(local_credentials.clone())
                    .remote_credentials(remote_credentials.clone())
                    .local_addr("127.0.0.1:1".parse().unwrap()),
                remote_peer_builder: Peer::builder()
                    .foundation("0")
                    .local_credentials(remote_credentials.clone())
                    .remote_credentials(local_credentials.clone())
                    .local_addr("127.0.0.1:2".parse().unwrap()),
            }
        }
    }

    impl FineControlBuilder {
        fn controlling(mut self, controlling: bool) -> Self {
            self.controlling = controlling;
            self
        }

        fn trickle_ice(mut self, trickle_ice: bool) -> Self {
            self.trickle_ice = trickle_ice;
            self
        }

        fn ice_lite(mut self, ice_lite: bool) -> Self {
            self.ice_lite = ice_lite;
            self
        }

        /// Whether the remote credentials are known to the checklist when built.  Not knowing
        /// the remote credentials is a normal occurrence with trickle ICE where a peer's
        /// connectivity check can arrive before its credentials.
        fn set_remote_credentials(mut self, set_remote_credentials: bool) -> Self {
            self.set_remote_credentials = set_remote_credentials;
            self
        }

        fn local_candidate(mut self, candidate: Candidate) -> Self {
            self.local_peer_builder.candidate = Some(candidate);
            self
        }

        fn build(self) -> FineControl {
            let mut local_set = ConnCheckListSet::builder(0, self.controlling)
                .trickle_ice(self.trickle_ice)
                .ice_lite(self.ice_lite)
                .build();
            let local_list = local_set.new_list();
            let local_list = local_set.mut_list(local_list).unwrap();
            local_list.add_component(1);
            let checklist_id = local_list.checklist_id;

            let local_peer = self.local_peer_builder.build();
            let remote_peer = self.remote_peer_builder.build();

            local_list.set_local_credentials(local_peer.local_credentials.clone().unwrap());
            if self.set_remote_credentials {
                local_list.set_remote_credentials(local_peer.remote_credentials.clone().unwrap());
            }
            if !self.trickle_ice {
                local_list.add_local_candidate(local_peer.candidate.clone());
                local_list.add_remote_candidate(remote_peer.candidate.clone());
            }

            FineControl {
                local: FineControlPeer {
                    component_id: 1,
                    peer: local_peer,
                    checklist_set: local_set,
                    checklist_id,
                },
                remote: remote_peer,
            }
        }
    }

    impl FineControl {
        fn builder() -> FineControlBuilder {
            FineControlBuilder::default()
        }

        fn local_list(&mut self) -> &mut ConnCheckList {
            self.local
                .checklist_set
                .mut_list(self.local.checklist_id)
                .unwrap()
        }

        fn set_remote_credentials(&mut self, credentials: Credentials) {
            self.local.peer.remote_credentials = Some(credentials.clone());
            self.remote.local_credentials = Some(credentials.clone());
            self.local_list().set_remote_credentials(credentials);
        }

        fn check_nomination(&mut self, pair: &CandidatePair, now: Instant) {
            let nominate_check = self
                .local_list()
                .pairs
                .matching_check(pair, Nominate::True)
                .unwrap();
            assert_eq!(nominate_check.state(), CandidatePairState::Waiting);
            let pair = nominate_check.pair.clone();
            let check_id = nominate_check.conncheck_id;
            let component_id = nominate_check.pair.local.component_id;
            assert!(self.local_list().pairs.is_triggered(&pair));

            let (valid_pair, valid_agent_id) =
                self.local_list().best_valid_pair(component_id).unwrap();
            assert_eq!(valid_pair, &pair);
            let valid_pair = valid_pair.clone();

            // perform one tick which will perform the nomination check
            send_next_check_and_response(&self.local.peer, &self.remote)
                .perform(&mut self.local.checklist_set, now);

            let nominate_check = self.local_list().pairs.check_by_id(check_id).unwrap();
            assert_eq!(nominate_check.state(), CandidatePairState::Succeeded);

            // check list is done
            assert_eq!(self.local_list().state(), CheckListState::Completed);
            assert_eq!(
                self.local_list().best_valid_pair(component_id).unwrap(),
                (&valid_pair, valid_agent_id)
            );

            let CheckListSetPollRet::Event {
                checklist_id: _,
                event: ConnCheckEvent::SelectedPair(_cid, selected_pair),
            } = self.local.checklist_set.poll(now)
            else {
                unreachable!();
            };
            assert_eq!(selected_pair.candidate_pair(), &valid_pair);
            assert_eq!(selected_pair.stun_agent_id(), valid_agent_id);
            let CheckListSetPollRet::Event {
                checklist_id: _,
                event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
            } = self.local.checklist_set.poll(now)
            else {
                unreachable!();
            };

            // perform one final tick attempt which should end the processing
            assert!(matches!(
                self.local.checklist_set.poll(now),
                CheckListSetPollRet::Completed
            ));
        }

        fn recv_data<T: AsRef<[u8]> + core::fmt::Debug>(&mut self, data: T, now: Instant) {
            let pair = CandidatePair::new(
                self.local.peer.candidate.clone(),
                self.remote.candidate.clone(),
            );
            self.recv_data_with_pair(&pair, data, now);
        }

        fn recv_data_with_pair<T: AsRef<[u8]> + core::fmt::Debug>(
            &mut self,
            pair: &CandidatePair,
            data: T,
            now: Instant,
        ) {
            let checklist_id = self.local.checklist_id;
            let transmit = Transmit::new(
                data.as_ref(),
                TransportType::Udp,
                pair.remote.address,
                pair.local.address,
            );
            let reply = self.local.checklist_set.incoming_data(
                checklist_id,
                pair.local.component_id,
                transmit,
                now,
                &mut None,
            );
            assert_eq!(reply.data.unwrap().as_ref(), data.as_ref());
        }
    }

    struct NextCheckAndResponse {
        #[allow(unused)]
        local_cand: Candidate,
        remote_agent: StunAgent,
        remote_auth: ShortTermAuth,
        remote_credentials: Credentials,
        local_credentials: Credentials,
        turn_server: Option<TurnServer>,
        error_response: Option<u16>,
        response_address: Option<SocketAddr>,
        unhandled_reply: bool,
    }

    impl NextCheckAndResponse {
        fn error_response(mut self, error_response: u16) -> Self {
            self.error_response = Some(error_response);
            self
        }

        fn response_address(mut self, address: SocketAddr) -> Self {
            self.response_address = Some(address);
            self
        }

        fn turn_server(mut self, server: TurnServer) -> Self {
            self.turn_server = Some(server);
            self
        }

        fn take_turn_server(&mut self) -> Option<TurnServer> {
            self.turn_server.take()
        }

        fn unhandled_reply(mut self) -> Self {
            self.unhandled_reply = true;
            self
        }

        fn send(&mut self, set: &mut ConnCheckListSet, now: Instant) -> Transmit<Box<[u8]>> {
            // perform one tick which will start a connectivity check with the peer
            match set.poll(now) {
                CheckListSetPollRet::WaitUntil(next) => assert_eq!(next, now),
                ret => {
                    error!("{ret:?}");
                    unreachable!()
                }
            }
            let Some(transmit) = set.poll_transmit(now) else {
                unreachable!()
            };
            let mut transmit = transmit.transmit;
            debug!("tick");

            // send a response (success or some kind of error like role-conflict)
            if let Some(turn) = self.turn_server.as_mut() {
                transmit = turn
                    .recv(transmit, now)
                    .unwrap()
                    .build()
                    .reinterpret_data(|data| data.into_boxed_slice());
            }
            transmit
        }

        fn response<T: AsRef<[u8]>>(
            &mut self,
            set: &mut ConnCheckListSet,
            transmit: Transmit<T>,
            now: Instant,
        ) {
            let mut reply = reply_to_conncheck(
                &mut self.remote_agent,
                &self.remote_auth,
                &self.remote_credentials,
                &self.local_credentials,
                transmit,
                self.error_response,
                self.response_address,
                now,
            )
            .unwrap();
            info!("reply: {reply:?}");

            if let Some(turn) = self.turn_server.as_mut() {
                reply = turn
                    .recv(reply, now)
                    .unwrap()
                    .build()
                    .reinterpret_data(|data| data.into_boxed_slice());
            }

            let checklist_id = set
                .checklists
                .iter()
                .map(|checklist| checklist.checklist_id)
                .next()
                .unwrap();
            let reply = set.incoming_data(checklist_id, 1, reply, now, &mut None);
            trace!("reply: {reply:?}");
            if !self.unhandled_reply {
                assert!(reply.handled);
            }
        }

        fn perform(&mut self, set: &mut ConnCheckListSet, now: Instant) {
            let transmit = self.send(set, now);
            self.response(set, transmit, now)
        }
    }

    fn send_next_check_and_response(local_peer: &Peer, remote_peer: &Peer) -> NextCheckAndResponse {
        let (remote_agent, remote_auth, _local_auth) =
            remote_peer.stun_agent_with_remote(local_peer.candidate.address);
        NextCheckAndResponse {
            local_cand: local_peer.candidate.clone(),
            remote_agent,
            remote_auth,
            remote_credentials: remote_peer.local_credentials.clone().unwrap(),
            local_credentials: remote_peer.remote_credentials.clone().unwrap(),
            turn_server: None,
            error_response: None,
            response_address: None,
            unhandled_reply: false,
        }
    }

    fn send_next_check_and_response2(
        local_cand: Candidate,
        remote_peer: &Peer,
    ) -> NextCheckAndResponse {
        let (remote_agent, remote_auth, _local_auth) =
            remote_peer.stun_agent_with_remote(local_cand.address);
        NextCheckAndResponse {
            local_cand,
            remote_agent,
            remote_auth,
            remote_credentials: remote_peer.local_credentials.clone().unwrap(),
            local_credentials: remote_peer.remote_credentials.clone().unwrap(),
            turn_server: None,
            error_response: None,
            response_address: None,
            unhandled_reply: false,
        }
    }

    #[test]
    fn very_fine_control1() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn role_conflict_response() {
        let _log = crate::tests::test_init_log();
        // start off in the controlled mode, otherwise, the test needs to do the nomination
        // check
        let mut state = FineControl::builder().controlling(false).build();
        let now = Instant::ZERO;

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .error_response(ErrorCode::ROLE_CONFLICT)
            .perform(&mut state.local.checklist_set, now);
        state.local_list().dump_check_state();
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Failed);

        // should have resulted in the check being retriggered (always a new
        // check in our implementation)
        let triggered_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        let check_id = triggered_check.conncheck_id;
        let pair = triggered_check.pair.clone();
        assert!(state.local_list().pairs.is_triggered(&pair));

        // perform the next tick which will have a different ice controlling/ed attribute
        let now = wait_advance(&mut state.local.checklist_set, now);
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let triggered_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn bad_username_conncheck() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        let local_list = state
            .local
            .checklist_set
            .mut_list(state.local.checklist_id)
            .unwrap();

        // set the wrong credentials and observe the failure
        let wrong_credentials =
            Credentials::new(String::from("wronguser"), String::from("wrongpass"));
        local_list.set_local_credentials(wrong_credentials);
        local_list.end_of_local_candidates();
        local_list.end_of_remote_candidates();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = local_list
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        let check_id = check.conncheck_id;
        assert_eq!(check.state(), CandidatePairState::Frozen);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .error_response(ErrorCode::UNAUTHORIZED)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Failed);

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Event {
                checklist_id: _,
                event: ConnCheckEvent::ComponentState(
                    _component_state,
                    ComponentConnectionState::Failed
                )
            }
        ));
        assert_eq!(state.local_list().state(), CheckListState::Failed);
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));
    }

    #[test]
    fn conncheck_tcp_active() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder();
        state.local_peer_builder = state
            .local_peer_builder
            .transport(TransportType::Tcp)
            .tcp_type(TcpType::Active);
        state.remote_peer_builder = state
            .remote_peer_builder
            .transport(TransportType::Tcp)
            .tcp_type(TcpType::Passive);
        let mut state = state.build();
        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let local_agent =
            StunAgent::builder(TransportType::Tcp, state.local.peer.candidate.base_address)
                .remote_addr(state.remote.candidate.address)
                .build();
        let mut local_auth = ShortTermAuth::new();
        let mut remote_auth = ShortTermAuth::new();
        state
            .local
            .peer
            .configure_stun_auth(&mut local_auth, &mut remote_auth);
        let mut remote_agent =
            StunAgent::builder(TransportType::Tcp, state.remote.candidate.address)
                .remote_addr(state.local.peer.candidate.base_address)
                .build();
        let now = Instant::ZERO;

        let CheckListSetPollRet::AllocateSocket {
            checklist_id: id,
            component_id: cid,
            transport,
            local_addr: from,
            remote_addr: to,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(id, state.local.checklist_id);
        assert_eq!(cid, state.local.peer.candidate.component_id);
        assert_eq!(from, state.local.peer.candidate.base_address);
        assert_eq!(to, state.remote.candidate.address);
        assert_eq!(transport, TransportType::Tcp);
        error!("tcp connect");

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        state.local.checklist_set.allocated_socket(
            id,
            cid,
            transport,
            from,
            to,
            Ok(local_agent.local_addr()),
            now,
        );
        error!("tcp connect replied");

        state.local.checklist_set.poll(now);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        assert_eq!(transmit.checklist_id, state.local.checklist_id);
        assert_eq!(
            transmit.transmit.from,
            state.local.peer.candidate.base_address
        );
        assert_eq!(transmit.transmit.to, state.remote.candidate.address);
        error!("tcp transmit");

        let Some(response) = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            state.local.peer.remote_credentials.as_ref().unwrap(),
            state.local.peer.local_credentials.as_ref().unwrap(),
            transmit.transmit,
            None,
            None,
            now,
        ) else {
            unreachable!();
        };
        error!("tcp reply");

        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::DontCare)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::InProgress);

        let ret = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            response,
            now,
            &mut None,
        );
        assert!(ret.handled);
        assert!(!ret.have_more_data);
        assert!(ret.data.is_none());
        error!("tcp replied");

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::WaitUntil(_) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
        let transmit = state.local.checklist_set.poll_transmit(now).unwrap();

        let Some(response) = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            state.local.peer.remote_credentials.as_ref().unwrap(),
            state.local.peer.local_credentials.as_ref().unwrap(),
            transmit.transmit,
            None,
            None,
            now,
        ) else {
            unreachable!();
        };
        state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            response,
            now,
            &mut None,
        );

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(selected_pair.candidate_pair, pair);

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Tcp,
            local_addr,
            remote_addr,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        assert_eq!(remote_addr, pair.remote.address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_tcp_passive() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder();
        state.local_peer_builder = state
            .local_peer_builder
            .transport(TransportType::Tcp)
            .local_addr("127.0.0.1:1000".parse().unwrap())
            .tcp_type(TcpType::Passive);
        state.remote_peer_builder = state
            .remote_peer_builder
            .transport(TransportType::Tcp)
            .local_addr("127.0.0.1:9".parse().unwrap())
            .tcp_type(TcpType::Active)
            .priority(10);
        let mut state = state.build();
        state.local_list().end_of_local_candidates();
        state.local_list().end_of_remote_candidates();
        let deadline = Instant::ZERO + PASSIVE_TCP_CHECK_TIMEOUT;
        assert_eq!(
            wait_advance(&mut state.local.checklist_set, Instant::ZERO),
            deadline
        );
        let now = deadline - Duration::from_secs(1);
        let remote_addr = SocketAddr::new(state.remote.candidate.base_address.ip(), 2000);
        let mut remote_cand = state.remote.candidate.clone();
        remote_cand.address = remote_addr;
        remote_cand.base_address = remote_addr;

        let pair = CandidatePair::new(state.local.peer.candidate.clone(), remote_cand.clone());
        let mut local_auth = ShortTermAuth::new();
        let mut remote_auth = ShortTermAuth::new();
        state
            .local
            .peer
            .configure_stun_auth(&mut local_auth, &mut remote_auth);
        let mut remote_agent = StunAgent::builder(TransportType::Tcp, remote_addr)
            .remote_addr(state.local.peer.candidate.base_address)
            .build();

        let request = ConnCheck::generate_stun_request(
            &pair,
            false,
            false,
            100,
            state.remote.local_credentials.clone().unwrap(),
            state.remote.remote_credentials.clone().unwrap(),
        )
        .unwrap();

        let transport = remote_agent.transport();
        assert!(
            state
                .local
                .checklist_set
                .incoming_data(
                    state.local.checklist_id,
                    1,
                    remote_agent
                        .send_request(
                            request.finish(),
                            state.local.peer.candidate.base_address,
                            now
                        )
                        .unwrap()
                        .reinterpret_data(|data| transmit_send(transport, data)),
                    now,
                    &mut None,
                )
                .handled
        );

        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Waiting);

        // success response
        let transmit = state.local.checklist_set.poll_transmit(now).unwrap();
        assert_eq!(transmit.checklist_id, state.local.checklist_id);
        assert_eq!(
            transmit.transmit.from,
            state.local.peer.candidate.base_address
        );
        assert_eq!(transmit.transmit.to, remote_cand.address);

        let response = Message::from_bytes(&transmit.transmit.data[2..]).unwrap();
        assert!(response.has_class(MessageClass::Success));

        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // triggered check
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        assert_eq!(transmit.checklist_id, state.local.checklist_id);
        assert_eq!(
            transmit.transmit.from,
            state.local.peer.candidate.base_address
        );
        assert_eq!(transmit.transmit.to, remote_cand.address);

        let Some(response) = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            state.local.peer.remote_credentials.as_ref().unwrap(),
            state.local.peer.local_credentials.as_ref().unwrap(),
            transmit.transmit,
            None,
            None,
            now,
        ) else {
            unreachable!();
        };
        state.local_list().dump_check_state();

        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::DontCare)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::InProgress);

        state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            response,
            now,
            &mut None,
        );
        error!("tcp replied");

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::WaitUntil(_) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
        // nominate triggered check
        let transmit = state.local.checklist_set.poll_transmit(now).unwrap();

        let Some(response) = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            state.local.peer.remote_credentials.as_ref().unwrap(),
            state.local.peer.local_credentials.as_ref().unwrap(),
            transmit.transmit,
            None,
            None,
            now,
        ) else {
            unreachable!();
        };

        let ret = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            response,
            now,
            &mut None,
        );
        assert!(ret.handled);
        assert!(!ret.have_more_data);
        assert!(ret.data.is_none());

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert!(candidate_pair_is_same_connection(
            &selected_pair.candidate_pair,
            &pair
        ));

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));
        assert!(matches!(
            state.local.checklist_set.poll(deadline),
            CheckListSetPollRet::WaitUntil(_)
        ));

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Tcp,
            local_addr,
            remote_addr,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        assert_eq!(remote_addr, pair.remote.address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    fn tcp_passive_end_of_candidates(remote_tcp_type: TcpType) -> FineControl {
        let mut state = FineControl::builder().controlling(false);
        state.local_peer_builder = state
            .local_peer_builder
            .transport(TransportType::Tcp)
            .local_addr("127.0.0.1:1000".parse().unwrap())
            .tcp_type(TcpType::Passive);
        state.remote_peer_builder = state
            .remote_peer_builder
            .transport(TransportType::Tcp)
            .local_addr("127.0.0.1:9".parse().unwrap())
            .tcp_type(remote_tcp_type)
            .priority(10);
        let mut state = state.build();
        state.local_list().end_of_local_candidates();
        state.local_list().end_of_remote_candidates();
        state
    }

    #[test]
    fn conncheck_tcp_passive_end_of_candidates_incompatible() {
        let _log = crate::tests::test_init_log();
        // nothing can connect to a passive candidate from another passive candidate
        let mut state = tcp_passive_end_of_candidates(TcpType::Passive);
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(1, ComponentConnectionState::Failed),
        } = state.local.checklist_set.poll(Instant::ZERO)
        else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_tcp_passive_end_of_candidates_timeout() {
        let _log = crate::tests::test_init_log();
        let mut state = tcp_passive_end_of_candidates(TcpType::Active);
        // no checks are sent from a passive candidate, wait for the peer to connect instead
        let deadline = Instant::ZERO + PASSIVE_TCP_CHECK_TIMEOUT;
        assert_eq!(
            wait_advance(&mut state.local.checklist_set, Instant::ZERO),
            deadline
        );

        // unauthenticated requests do not add checks or extend the wait
        let now = deadline - Duration::from_secs(1);
        let request = generate_binding_request(
            10,
            true,
            true,
            100,
            state.remote.local_credentials.clone().unwrap(),
            Credentials::new("luser".into(), "wrong".into()),
        )
        .unwrap();
        let transmit = Transmit::new(
            transmit_send(TransportType::Tcp, request.finish()),
            TransportType::Tcp,
            "127.0.0.1:2000".parse().unwrap(),
            state.local.peer.candidate.base_address,
        );
        let checklist_id = state.local.checklist_id;
        let set = &mut state.local.checklist_set;
        assert!(
            set.incoming_data(checklist_id, 1, transmit, now, &mut None)
                .handled
        );
        let response = set.poll_transmit(now).unwrap().transmit;
        let response = Message::from_bytes(&response.data[2..]).unwrap();
        assert!(response.has_class(MessageClass::Error));
        let now = wait_advance(set, now);
        assert_eq!(wait_advance(set, now), deadline);
        assert!(state.local_list().pairs.pairs.is_empty());

        let set = &mut state.local.checklist_set;
        let CheckListSetPollRet::Completed = set.poll(deadline) else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(1, ComponentConnectionState::Failed),
        } = set.poll(deadline)
        else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_tcp_passive_deadline_with_idle_checklist() {
        let _log = crate::tests::test_init_log();
        for passive_first in [true, false] {
            let state = tcp_passive_end_of_candidates(TcpType::Active);
            let mut set = ConnCheckListSet::builder(0, false).build();
            if !passive_first {
                set.new_list();
            }
            let checklist_id = set.new_list();
            let list = set.mut_list(checklist_id).unwrap();
            list.add_component(1);
            list.set_local_credentials(state.local.peer.local_credentials.clone().unwrap());
            list.set_remote_credentials(state.local.peer.remote_credentials.clone().unwrap());
            list.add_local_candidate(state.local.peer.candidate.clone());
            list.add_remote_candidate(state.remote.candidate.clone());
            list.end_of_local_candidates();
            list.end_of_remote_candidates();
            if passive_first {
                set.new_list();
            }

            let deadline = Instant::ZERO + PASSIVE_TCP_CHECK_TIMEOUT;
            assert_eq!(wait_advance(&mut set, Instant::ZERO), deadline);
            assert_eq!(
                wait_advance(&mut set, deadline - Duration::from_secs(1)),
                deadline
            );
            // Depending on traversal order, completion or a wait precedes the queued event.
            match set.poll(deadline) {
                CheckListSetPollRet::Completed => (),
                CheckListSetPollRet::WaitUntil(next) if next > deadline => (),
                other => panic!("expected completion or wait before failure event, got {other:?}"),
            }
            let CheckListSetPollRet::Event {
                checklist_id: failed_id,
                event: ConnCheckEvent::ComponentState(1, ComponentConnectionState::Failed),
            } = set.poll(deadline)
            else {
                unreachable!();
            };
            assert_eq!(failed_id, checklist_id);
        }
    }

    #[test]
    fn conncheck_tcp_passive_end_of_candidates_restart_close() {
        let _log = crate::tests::test_init_log();
        let mut state = tcp_passive_end_of_candidates(TcpType::Active);
        let deadline = wait_advance(&mut state.local.checklist_set, Instant::ZERO);

        // a new generation does not inherit the wait
        let now = deadline - Duration::from_secs(1);
        let remove = state.local_list().restart(&RestartStreamConfig::new());
        let checklist_id = state.local.checklist_id;
        state
            .local
            .checklist_set
            .remove_checks(checklist_id, remove, now);
        assert!(wait_advance(&mut state.local.checklist_set, now) > deadline);
        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);
        state.local_list().end_of_local_candidates();
        state.local_list().end_of_remote_candidates();
        assert_eq!(
            wait_advance(&mut state.local.checklist_set, deadline),
            deadline + PASSIVE_TCP_CHECK_TIMEOUT
        );

        // closing ends the wait without failing
        let set = &mut state.local.checklist_set;
        set.close(deadline);
        let CheckListSetPollRet::Completed = set.poll(deadline) else {
            unreachable!();
        };
        let CheckListSetPollRet::Closed = set.poll(deadline) else {
            unreachable!();
        };
    }

    fn remote_generate_check<'a>(
        remote_peer: &Peer,
        remote_agent: &'a mut StunAgent,
        to: SocketAddr,
        nominate: bool,
        controlling: bool,
        now: Instant,
    ) -> Transmit<Data<'a>> {
        // send a request from some unknown to the local agent address to produce a peer
        // reflexive candidate on the local agent
        let mut request = Message::builder_request(BINDING, MessageWriteVec::new());
        let priority = Priority::new(remote_peer.candidate.priority);
        request.add_attribute(&priority).unwrap();
        if controlling {
            request.add_attribute(&IceControlling::new(200)).unwrap();
        } else {
            request.add_attribute(&IceControlled::new(200)).unwrap();
        }
        let username = Username::new(
            &(remote_peer.remote_credentials.clone().unwrap().ufrag
                + ":"
                + &remote_peer.local_credentials.clone().unwrap().ufrag),
        )
        .unwrap();
        request.add_attribute(&username).unwrap();
        if nominate {
            request.add_attribute(&UseCandidate::new()).unwrap();
        }
        request
            .add_message_integrity(
                &MessageIntegrityCredentials::ShortTerm(
                    remote_peer.remote_credentials.clone().unwrap().into(),
                ),
                IntegrityAlgorithm::Sha1,
            )
            .unwrap();
        request.add_fingerprint().unwrap();

        remote_agent
            .send_request(request.finish(), to, now)
            .unwrap()
    }

    #[test]
    fn conncheck_incoming_prflx() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let initial_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Frozen);

        let unknown_remote_peer = Peer::builder()
            .local_addr("127.0.0.1:90".parse().unwrap())
            .foundation("1")
            .local_credentials(state.remote.local_credentials.clone().unwrap())
            .remote_credentials(state.local.peer.local_credentials.clone().unwrap())
            .build();
        let (mut remote_agent, _remote_auth, mut local_auth) = unknown_remote_peer.stun_agent();

        let local_addr = state.local.peer.candidate.base_address;
        let transmit = remote_generate_check(
            &unknown_remote_peer,
            &mut remote_agent,
            local_addr,
            false,
            false,
            now,
        );

        info!("sending prflx request");
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, local_addr);
        assert!(response.has_class(MessageClass::Success));
        info!("have prflx response");

        // The stun request has created a new peer reflexive triggered check
        let mut prflx_remote_candidate = unknown_remote_peer.candidate.clone();
        prflx_remote_candidate.candidate_type = CandidateType::PeerReflexive;
        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            unknown_remote_peer.candidate.clone(),
        );
        state.local_list().dump_check_state();
        let triggered_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::Waiting);
        let check_id = triggered_check.conncheck_id;

        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        info!("perform triggered check");
        send_next_check_and_response(&state.local.peer, &unknown_remote_peer)
            .perform(&mut state.local.checklist_set, now);

        info!("have reply to triggered check");
        let triggered_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::Succeeded);
        let nominated_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(nominated_check.state(), CandidatePairState::Waiting);
        let check_id = nominated_check.conncheck_id;
        info!("perform nominated check");

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let now = wait_advance(&mut state.local.checklist_set, now);
        send_next_check_and_response(&state.local.peer, &unknown_remote_peer)
            .perform(&mut state.local.checklist_set, now);

        info!("have reply to nominated check");
        let nominated_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominated_check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed,
        ));

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_response_prflx() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let initial_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Frozen);
        let check_id = initial_check.conncheck_id;

        let unknown_remote_peer = Peer::builder()
            .foundation("1")
            .local_credentials(state.remote.local_credentials.clone().unwrap())
            .remote_credentials(state.local.peer.local_credentials.clone().unwrap())
            .build();
        let (remote_agent, _remote_auth, _local_auth) = unknown_remote_peer.stun_agent();

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // send the next connectivity check but response with a different xor-mapped-address
        // which should result in a PeerReflexive address being produced in the check list
        send_next_check_and_response(&state.local.peer, &state.remote)
            .response_address(remote_agent.local_addr())
            .perform(&mut state.local.checklist_set, now);
        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Succeeded);

        // construct the peer reflexive pair
        let unknown_pair = CandidatePair::new(
            Candidate::builder(
                unknown_remote_peer.candidate.component_id,
                CandidateType::PeerReflexive,
                TransportType::Udp,
                "0",
                unknown_remote_peer.candidate.address,
            )
            .base_address(state.local.peer.candidate.base_address)
            .build(),
            state.remote.candidate.clone(),
        );
        let nominated_check = state
            .local_list()
            .pairs
            .matching_check(&unknown_pair, Nominate::True)
            .unwrap();
        assert_eq!(nominated_check.state(), CandidatePairState::Waiting);
        let check_id = nominated_check.conncheck_id;

        state.local_list().dump_check_state();

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        send_next_check_and_response(&state.local.peer, &state.remote)
            .response_address(unknown_remote_peer.candidate.address)
            .perform(&mut state.local.checklist_set, now);
        let nominated_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominated_check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed,
        ));

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_trickle_ice() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().trickle_ice(true).build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with no candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let local_candidate = state.local.peer.candidate.clone();
        state.local_list().add_local_candidate(local_candidate);

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with only a local candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);

        // adding one local and one remote candidate that can be paired should have generated
        // the relevant waiting check. Not frozen because there is not other check with the
        // same foundation that already exists
        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Waiting);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        state.local_list().dump_check_state();

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_trickle_ice_no_remote_candidates_fail() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().trickle_ice(true).build();
        let local_candidate = state.local.peer.candidate.clone();

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let now = Instant::ZERO;

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with no candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        state.local_list().end_of_local_candidates();

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with only a local candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        state.local_list().end_of_remote_candidates();

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Failed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::Completed));
        // a checklist with only a local candidates but no more possible candidates will error
        assert_eq!(state.local_list().state(), CheckListState::Failed);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local_candidate.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_set_trickle_no_checks() {
        let _log = crate::tests::test_init_log();
        // ensure that a set of empty lists does not busyloop
        let mut set = ConnCheckListSet::builder(0, false)
            .trickle_ice(true)
            .build();
        let _list1_id = set.new_list();
        let _list2_id = set.new_list();

        let now = Instant::ZERO;
        let CheckListSetPollRet::WaitUntil(_now) = set.poll(now) else {
            unreachable!();
        };

        set.close(now);

        let CheckListSetPollRet::Completed = set.poll(now) else {
            unreachable!();
        };

        let CheckListSetPollRet::Closed = set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_incoming_request_while_local_in_progress() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let initial_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Frozen);
        let check_id = initial_check.conncheck_id;

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let now = Instant::ZERO;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // send the conncheck (unanswered)
        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));
        let Some(_) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!()
        };
        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::InProgress);
        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let (mut remote_agent, _remote_auth, _local_auth) = state.remote.stun_agent();
        let local_addr = state.local.peer.stun_agent().0.local_addr();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            local_addr,
            false,
            false,
            now,
        );

        info!("sending request");
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        // eat the success response
        state.local.checklist_set.poll_transmit(now).unwrap();
        let now = wait_advance(&mut state.local.checklist_set, now);

        // after the remote has sent the check, the previous check should still be in the same
        // state
        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::InProgress);
        // TODO: check for retransmit cancellation

        // a new triggered check should have been created
        let triggered_check = state
            .local_list()
            .pairs
            .pairs
            .iter()
            .find(|check| {
                check.conncheck_id != check_id
                    && check.pair == pair
                    && Nominate::False == check.nominate
            })
            .unwrap();
        assert_ne!(check_id, triggered_check.conncheck_id);
        let check_id = triggered_check.conncheck_id;
        info!("perform triggered check");
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let triggered_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_check_double_triggered() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().controlling(false).build();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let initial_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Frozen);
        let check_id = initial_check.conncheck_id;

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let now = Instant::ZERO;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // send the conncheck, reply with ROLE_CONFLICT
        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .error_response(ErrorCode::ROLE_CONFLICT)
            .perform(&mut state.local.checklist_set, now);
        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Failed);

        // then hold onto the triggered transmit which removes the check from the triggered queue
        let triggered_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        let check_id = triggered_check.conncheck_id;
        let pair = triggered_check.pair.clone();
        assert!(state.local_list().pairs.is_triggered(&pair));
        let now = wait_advance(&mut state.local.checklist_set, now);
        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        // receive a normal request as if the remote is doing its own possibly triggered check.
        // The handling of this will add another triggered check entry.
        let (mut remote_agent, _remote_auth, _local_auth) = state.remote.stun_agent();
        let local_addr = state.local.peer.stun_agent().0.local_addr();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            local_addr,
            false,
            false,
            now,
        );

        info!("sending request");
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        // eat the success response
        let Some(CheckListSetTransmit {
            checklist_id: _,
            transmit: _,
        }) = state.local.checklist_set.poll_transmit(now)
        else {
            unreachable!()
        };
        // ignore response
        state.local.checklist_set.poll_transmit(now).unwrap();

        // after the remote has sent the check, the previous check should still be in the same
        // state
        let triggered_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::InProgress);

        // a new triggered check should not have been created
        let triggered_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check_id, triggered_check.conncheck_id);

        // handling of this second triggered check used to produce a large wait that was exposed to
        // outside and could cause a visible stall.  Now that path panics if a check is attempted
        // to be started twice.
        info!("perform triggered check 2");
        let now = wait_advance(&mut state.local.checklist_set, now);
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        // we still haven't replied to the original triggered check
        let triggered_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(triggered_check.state(), CandidatePairState::InProgress);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_trickle_ice_prflx_check_before_remote_credentials() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder()
            .controlling(true)
            .trickle_ice(true)
            .build();

        let local_candidate = state.local.peer.candidate.clone();
        state.local_list().add_local_candidate(local_candidate);

        let remote_credentials = generate_random_credentials();
        state.local.peer.remote_credentials = Some(remote_credentials.clone());
        state.remote.local_credentials = Some(remote_credentials.clone());
        let remote_peer = Peer::builder()
            .local_addr(state.remote.candidate.base_address)
            .foundation(&state.remote.candidate.foundation)
            .local_credentials(remote_credentials.clone())
            .remote_credentials(state.local.peer.local_credentials.clone().unwrap())
            .build();
        let (mut remote_agent, _remote_auth, _local_auth) = state.remote.stun_agent();
        let now = Instant::ZERO;
        let to = state.local.peer.candidate.base_address;
        let transmit =
            remote_generate_check(&remote_peer, &mut remote_agent, to, false, false, now);

        info!("sending prflx request");
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);

        let mut peer_reflexive_remote = state.remote.candidate.clone();
        peer_reflexive_remote.candidate_type = CandidateType::PeerReflexive;
        // XXX: implementation detail...
        peer_reflexive_remote.foundation = String::from("rflx");
        let pair = CandidatePair::new(state.local.peer.candidate.clone(), peer_reflexive_remote);

        let prflx_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(prflx_check.state(), CandidatePairState::Waiting);
        let check_id = prflx_check.conncheck_id;
        let ret = state.local.checklist_set.poll_transmit(now);
        // response to prflx request
        let Some(CheckListSetTransmit {
            checklist_id: _,
            transmit,
        }) = ret
        else {
            error!("{ret:?}");
            unreachable!()
        };
        assert_eq!(transmit.from, state.local.peer.candidate.base_address);
        assert_eq!(transmit.to, state.remote.candidate.base_address);
        let response = Message::from_bytes(&transmit.data).unwrap();
        response
            .validate_integrity(&MessageIntegrityCredentials::ShortTerm(
                state.local.peer.local_credentials.clone().unwrap().into(),
            ))
            .unwrap();

        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // send the triggered conncheck which will fail due to incorrect credentials and be ignored
        send_next_check_and_response(&state.local.peer, &state.remote)
            .unhandled_reply()
            .perform(&mut state.local.checklist_set, now);
        let prflx_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(prflx_check.state(), CandidatePairState::InProgress);

        // correct remote credentials arrive
        info!("Correct remote credentials set");
        state.set_remote_credentials(remote_credentials);

        // send the updated check which should succeed
        let now = wait_advance(&mut state.local.checklist_set, now);
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let prflx_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(prflx_check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    /// A controlled agent can receive a nominating (USE-CANDIDATE) binding request before the
    /// remote credentials have been signalled.  The resulting triggered check cannot be
    /// performed until the remote credentials arrive and must not be lost in the meantime.
    #[test]
    fn conncheck_trickle_ice_nominating_check_before_remote_credentials() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder()
            .controlling(false)
            .trickle_ice(true)
            .set_remote_credentials(false)
            .build();
        let now = Instant::ZERO;

        let local_candidate = state.local.peer.candidate.clone();
        state.local_list().add_local_candidate(local_candidate);
        assert!(state.local_list().remote_credentials().is_none());

        let mut remote_agent = StunAgent::builder(
            state.remote.candidate.transport_type,
            state.remote.candidate.base_address,
        )
        .build();
        let to = state.local.peer.candidate.base_address;
        let transmit = remote_generate_check(&state.remote, &mut remote_agent, to, true, true, now);

        info!("sending nominating prflx request without any remote credentials");
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);

        // response to the prflx request
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(response.has_class(MessageClass::Success));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));

        let mut peer_reflexive_remote = state.remote.candidate.clone();
        peer_reflexive_remote.candidate_type = CandidateType::PeerReflexive;
        // XXX: implementation detail...
        peer_reflexive_remote.foundation = String::from("rflx");
        let pair = CandidatePair::new(state.local.peer.candidate.clone(), peer_reflexive_remote);

        let nominate_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Waiting);
        let check_id = nominate_check.conncheck_id;
        let check_pair = nominate_check.pair.clone();
        assert!(state.local_list().pairs.is_triggered(&check_pair));

        // polling without any remote credentials cannot perform the triggered check and must
        // not lose it either.
        let now = wait_advance(&mut state.local.checklist_set, now);
        let CheckListSetPollRet::WaitUntil(wait) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
        // nothing can be done until the remote credentials arrive, poll() must not ask to be
        // called again straight away
        assert!(wait > now);
        assert!(state.local.checklist_set.poll_transmit(now).is_none());
        let nominate_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Waiting);
        assert!(state.local_list().pairs.is_triggered(&check_pair));

        // the remote credentials arrive
        info!("remote credentials set");
        let remote_credentials = state.remote.local_credentials.clone().unwrap();
        state.set_remote_credentials(remote_credentials);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // the triggered check is now performed and nominates the pair
        info!("perform triggered nominating check");
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let nominate_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Succeeded);
        assert!(nominate_check.nominate());
        assert_eq!(state.local_list().state(), CheckListState::Completed);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));

        state.local.checklist_set.close(now);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    fn turn_allocate(
        client: &mut TurnClient,
        server: &mut TurnServer,
        turn_alloc_addr: SocketAddr,
        now: Instant,
    ) -> Instant {
        let transmit = client.poll_transmit(now).unwrap();
        let msg = Message::from_bytes(&transmit.data).unwrap();
        assert!(msg.has_method(ALLOCATE));
        let transmit = server.recv(transmit, now).unwrap().build();
        let ret = client.recv(transmit, now);
        assert!(matches!(ret, TurnRecvRet::Handled));
        let TurnPollRet::WaitUntil(now) = client.poll(now) else {
            unreachable!();
        };
        let transmit = client.poll_transmit(now).unwrap();
        let msg = Message::from_bytes(&transmit.data).unwrap();
        assert!(msg.has_method(ALLOCATE));
        assert!(server.recv(transmit, now).is_none());
        let TurnServerPollRet::AllocateSocket {
            transport,
            listen_addr,
            client_addr,
            allocation_transport,
            family,
        } = server.poll(now)
        else {
            unreachable!();
        };
        server.allocated_socket(
            transport,
            listen_addr,
            client_addr,
            allocation_transport,
            family,
            Ok(turn_alloc_addr),
            now,
        );
        let transmit = server.poll_transmit(now).unwrap();
        let ret = client.recv(transmit, now);
        assert!(matches!(ret, TurnRecvRet::Handled));
        assert!(client.relayed_addresses().count() > 0);
        now
    }

    fn set_handle_permission(
        set: &mut ConnCheckListSet,
        turn_server: &mut TurnServer,
        now: Instant,
    ) -> Instant {
        let Some(transmit) = set.poll_transmit(now) else {
            unreachable!()
        };
        let msg = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert_eq!(msg.method(), CREATE_PERMISSION);
        let checklist_id = transmit.checklist_id;
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let msg = Message::from_bytes(&transmit.data).unwrap();
        assert_eq!(msg.method(), CREATE_PERMISSION);

        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        set.incoming_data(checklist_id, 1, transmit, now, &mut None);
        match set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => {
                error!("{ret:?}");
                unreachable!()
            }
        }
    }

    fn turn_allocate_udp(client_transport: TransportType) {
        let local_addr = "127.0.0.1:1".parse::<SocketAddr>().unwrap();
        let turn_addr = "127.0.0.1:3478".parse::<SocketAddr>().unwrap();
        let turn_alloc_addr = "127.0.0.1:3000".parse::<SocketAddr>().unwrap();
        let turn_credentials = TurnCredentials::new("tuser", "tpass");
        let mut state = FineControl::builder()
            .local_candidate(
                Candidate::builder(
                    1,
                    CandidateType::Relayed,
                    TransportType::Udp,
                    "0",
                    turn_alloc_addr,
                )
                .priority(8000)
                .base_address(turn_alloc_addr)
                .related_address(local_addr)
                .build(),
            )
            .trickle_ice(true)
            .build();

        let now = Instant::ZERO;
        let mut turn_server = TurnServer::new(client_transport, turn_addr, "realm".to_owned());
        turn_server.add_user(
            turn_credentials.username().to_owned(),
            turn_credentials.password().to_owned(),
        );
        let mut turn_client = match client_transport {
            TransportType::Udp => TurnClientUdp::allocate(
                local_addr,
                turn_addr,
                turn_client_proto::api::TurnConfig::new(turn_credentials),
            )
            .into(),
            TransportType::Tcp => TurnClientTcp::allocate(
                local_addr,
                turn_addr,
                turn_client_proto::api::TurnConfig::new(turn_credentials),
            )
            .into(),
        };
        let now = turn_allocate(&mut turn_client, &mut turn_server, turn_alloc_addr, now);

        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_gathered_candidate(GatheredCandidate {
                candidate: local_candidate,
                turn_agent: Some(Box::new(turn_client)),
            });
        assert_eq!(state.local.component_id, 1);

        let now = match state.local.checklist_set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => {
                error!("{ret:?}");
                unreachable!()
            }
        };
        let now = set_handle_permission(&mut state.local.checklist_set, &mut turn_server, now);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::InProgress);
        let check_id = check.conncheck_id;

        // perform one tick which will start a connectivity check with the peer
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);
        let turn_server = response.take_turn_server().unwrap();
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        // should have resulted in a nomination and therefore a triggered check (always a new
        // check in our implementation)
        let nominate_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        let pair = nominate_check.pair.clone();
        let check_id = nominate_check.conncheck_id;
        assert!(state.local_list().pairs.is_triggered(&pair));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will perform the nomination check
        let now = wait_advance(&mut state.local.checklist_set, now);
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);
        let mut turn_server = response.take_turn_server().unwrap();

        error!("nominated id {check_id:?}");
        let nominate_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Succeeded);

        // check list is done
        assert_eq!(state.local_list().state(), CheckListState::Completed);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one final tick attempt which should end the processing
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));

        let now = wait_advance(&mut state.local.checklist_set, now);
        set_handle_channel_bind(&mut state.local.checklist_set, &mut turn_server, now);

        state.local.checklist_set.close(now);

        // no RemoveSocket until the TURN DELETE is handled
        let CheckListSetPollRet::WaitUntil(now) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let checklist_id = transmit.checklist_id;
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        let reply =
            state
                .local
                .checklist_set
                .incoming_data(checklist_id, 1, transmit, now, &mut None);
        assert!(reply.handled);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport,
            local_addr: remove_local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(transport, client_transport);
        assert_eq!(remove_local_addr, local_addr);

        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn turn_udp_allocate_udp() {
        let _log = crate::tests::test_init_log();
        turn_allocate_udp(TransportType::Udp);
    }

    #[test]
    fn turn_tcp_allocate_udp() {
        let _log = crate::tests::test_init_log();
        turn_allocate_udp(TransportType::Tcp);
    }

    #[test]
    fn turn_tcp_multiple_data_indications_in_one_recv() {
        let _log = crate::tests::test_init_log();
        let local_addr = "127.0.0.1:1".parse::<SocketAddr>().unwrap();
        let turn_addr = "127.0.0.1:3478".parse::<SocketAddr>().unwrap();
        let turn_alloc_addr = "127.0.0.1:3000".parse::<SocketAddr>().unwrap();
        let credentials = TurnCredentials::new("tuser", "tpass");
        let mut state = FineControl::builder()
            .local_candidate(
                Candidate::builder(
                    1,
                    CandidateType::Relayed,
                    TransportType::Udp,
                    "0",
                    turn_alloc_addr,
                )
                .priority(8000)
                .base_address(turn_alloc_addr)
                .related_address(local_addr)
                .build(),
            )
            .trickle_ice(true)
            .build();
        let peer_addr = state.remote.candidate.address;
        let now = Instant::ZERO;
        let mut turn_server = TurnServer::new(TransportType::Tcp, turn_addr, "realm".to_owned());
        turn_server.add_user(
            credentials.username().to_owned(),
            credentials.password().to_owned(),
        );
        let mut turn_client = TurnClient::from(TurnClientTcp::allocate(
            local_addr,
            turn_addr,
            turn_client_proto::api::TurnConfig::new(credentials),
        ));
        let now = turn_allocate(&mut turn_client, &mut turn_server, turn_alloc_addr, now);
        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_gathered_candidate(GatheredCandidate {
                candidate: local_candidate,
                turn_agent: Some(Box::new(turn_client)),
            });
        let now = match state.local.checklist_set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => panic!("unexpected poll: {ret:?}"),
        };
        let now = set_handle_permission(&mut state.local.checklist_set, &mut turn_server, now);

        let agent_id = state
            .local_list()
            .agents
            .find_agent_for_5tuple(TransportType::Udp, turn_alloc_addr, peer_addr)
            .map(|(id, _)| id)
            .unwrap_or_else(|| {
                state
                    .local_list()
                    .agents
                    .add_agent_for_5tuple(TransportType::Udp, turn_alloc_addr, peer_addr, None)
                    .0
            });
        state
            .local_list()
            .agents
            .mut_agent_by_id(agent_id)
            .unwrap()
            .validated_peer(peer_addr);

        let payloads = [vec![1; 160], vec![2; 1296], vec![3; 1200]];
        let mut tcp_data = Vec::new();
        for payload in &payloads {
            let mut msg = Message::builder_indication(DATA, MessageWriteVec::new());
            msg.add_attribute(&XorPeerAddress::new(peer_addr, msg.transaction_id()))
                .unwrap();
            msg.add_attribute(&TurnData::new(payload)).unwrap();
            tcp_data.extend(msg.finish());
        }

        let transmit = Transmit::new(tcp_data, TransportType::Tcp, turn_addr, local_addr);
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.have_more_data);
        for payload in payloads {
            let received = state.local_list().poll_recv().unwrap();
            assert_eq!(received.component_id, 1);
            assert_eq!(received.data, payload);
        }
        assert!(state.local_list().poll_recv().is_none());
    }

    #[test]
    fn turn_udp_delayed_create_permission() {
        let _log = crate::tests::test_init_log();
        let local_addr = "127.0.0.1:1".parse::<SocketAddr>().unwrap();
        let turn_addr = "127.0.0.1:3478".parse::<SocketAddr>().unwrap();
        let turn_alloc_addr = "127.0.0.1:3000".parse::<SocketAddr>().unwrap();
        let turn_credentials = TurnCredentials::new("tuser", "tpass");
        let mut state = FineControl::builder()
            .local_candidate(
                Candidate::builder(
                    1,
                    CandidateType::Relayed,
                    TransportType::Udp,
                    "0",
                    turn_alloc_addr,
                )
                .priority(8000)
                .base_address(turn_alloc_addr)
                .related_address(local_addr)
                .build(),
            )
            .trickle_ice(true)
            .build();

        let now = Instant::ZERO;
        let mut turn_server = TurnServer::new(TransportType::Udp, turn_addr, "realm".to_owned());
        turn_server.add_user(
            turn_credentials.username().to_owned(),
            turn_credentials.password().to_owned(),
        );
        let mut turn_client = TurnClientUdp::allocate(
            local_addr,
            turn_addr,
            turn_client_proto::api::TurnConfig::new(turn_credentials),
        )
        .into();
        let now = turn_allocate(&mut turn_client, &mut turn_server, turn_alloc_addr, now);

        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_gathered_candidate(GatheredCandidate {
                candidate: local_candidate,
                turn_agent: Some(Box::new(turn_client)),
            });
        assert_eq!(state.local.component_id, 1);

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let now = match state.local.checklist_set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => {
                error!("{ret:?}");
                unreachable!()
            }
        };
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!()
        };
        let msg = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert_eq!(msg.method(), CREATE_PERMISSION);
        let checklist_id = transmit.checklist_id;
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let msg = Message::from_bytes(&transmit.data).unwrap();
        assert_eq!(msg.method(), CREATE_PERMISSION);

        let CheckListSetPollRet::WaitUntil(now) = state.local.checklist_set.poll(now) else {
            unreachable!();
        };

        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        state
            .local
            .checklist_set
            .incoming_data(checklist_id, 1, transmit, now, &mut None);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);
        let turn_server = response.take_turn_server().unwrap();
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        // should have resulted in a nomination and therefore a triggered check (always a new
        // check in our implementation)
        let nominate_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        let pair = nominate_check.pair.clone();
        let check_id = nominate_check.conncheck_id;
        assert!(state.local_list().pairs.is_triggered(&pair));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will perform the nomination check
        let now = wait_advance(&mut state.local.checklist_set, now);
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);

        error!("nominated id {check_id:?}");
        let nominate_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Succeeded);

        // check list is done
        assert_eq!(state.local_list().state(), CheckListState::Completed);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one final tick attempt which should end the processing
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));
    }

    fn set_handle_tcp_connect(
        set: &mut ConnCheckListSet,
        turn_server: &mut TurnServer,
        tcp_local_addr: SocketAddr,
        now: Instant,
    ) -> Instant {
        let transmit = set.poll_transmit(now).unwrap();
        let msg = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert_eq!(msg.method(), CONNECT);
        let checklist_id = transmit.checklist_id;
        assert!(turn_server.recv(transmit.transmit, now).is_none());

        let TurnServerPollRet::TcpConnect {
            relayed_addr,
            peer_addr,
            listen_addr,
            client_addr,
        } = turn_server.poll(now)
        else {
            unreachable!();
        };
        turn_server.tcp_connected(
            relayed_addr,
            peer_addr,
            listen_addr,
            client_addr,
            Ok(listen_addr),
            now,
        );
        let transmit = turn_server.poll_transmit(now).unwrap();
        let msg = Message::from_bytes(&transmit.data).unwrap();
        assert_eq!(msg.method(), CONNECT);

        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        let reply = set.incoming_data(checklist_id, 1, transmit, now, &mut None);
        assert!(reply.handled);
        let CheckListSetPollRet::AllocateSocket {
            checklist_id,
            component_id,
            transport,
            local_addr,
            remote_addr,
        } = set.poll(now)
        else {
            unreachable!();
        };
        set.allocated_socket(
            checklist_id,
            component_id,
            transport,
            local_addr,
            remote_addr,
            Ok(tcp_local_addr),
            now,
        );
        let CheckListSetPollRet::WaitUntil(now) = set.poll(now) else {
            unreachable!();
        };
        let transmit = set.poll_transmit(now).unwrap();
        let msg = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(msg.has_method(CONNECTION_BIND));
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let reply = set.incoming_data(checklist_id, 1, transmit, now, &mut None);
        assert!(reply.handled);
        match set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => {
                error!("{ret:?}");
                unreachable!()
            }
        }
    }

    fn set_handle_channel_bind(
        set: &mut ConnCheckListSet,
        turn_server: &mut TurnServer,
        now: Instant,
    ) {
        let Some(transmit) = set.poll_transmit(now) else {
            unreachable!();
        };
        let checklist_id = transmit.checklist_id;
        let channel_bind = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(channel_bind.has_class(MessageClass::Request));
        assert!(channel_bind.has_method(CHANNEL_BIND));
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        let reply = set.incoming_data(checklist_id, 1, transmit, now, &mut None);
        assert!(reply.handled);
    }

    #[test]
    fn turn_tcp_create_permission() {
        let _log = crate::tests::test_init_log();
        let local_addr = "127.0.0.1:1".parse::<SocketAddr>().unwrap();
        let turn_addr = "127.0.0.1:3478".parse::<SocketAddr>().unwrap();
        let turn_alloc_addr = "127.0.0.1:3000".parse::<SocketAddr>().unwrap();
        let local_tcp_addr = "127.0.0.1:999".parse::<SocketAddr>().unwrap();
        let turn_credentials = TurnCredentials::new("tuser", "tpass");
        let mut builder = FineControl::builder()
            .local_candidate(
                Candidate::builder(
                    1,
                    CandidateType::Relayed,
                    TransportType::Tcp,
                    "0",
                    turn_alloc_addr,
                )
                .priority(8000)
                .base_address(turn_alloc_addr)
                .related_address(local_addr)
                .tcp_type(TcpType::Active)
                .build(),
            )
            .trickle_ice(true);
        builder.remote_peer_builder = builder
            .remote_peer_builder
            .transport(TransportType::Tcp)
            .tcp_type(TcpType::Passive);
        let mut state = builder.build();

        let mut local_auth = ShortTermAuth::new();
        let mut remote_auth = ShortTermAuth::new();
        state
            .remote
            .configure_stun_auth(&mut remote_auth, &mut local_auth);

        let now = Instant::ZERO;
        let mut turn_server = TurnServer::new(TransportType::Tcp, turn_addr, "realm".to_owned());
        turn_server.add_user(
            turn_credentials.username().to_owned(),
            turn_credentials.password().to_owned(),
        );
        let mut config = turn_client_proto::api::TurnConfig::new(turn_credentials);
        config.set_allocation_transport(TransportType::Tcp);
        let mut turn_client =
            TurnClient::from(TurnClientTcp::allocate(local_addr, turn_addr, config));
        let now = turn_allocate(&mut turn_client, &mut turn_server, turn_alloc_addr, now);

        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_gathered_candidate(GatheredCandidate {
                candidate: local_candidate,
                turn_agent: Some(Box::new(turn_client)),
            });
        assert_eq!(state.local.component_id, 1);

        let now = match state.local.checklist_set.poll(now) {
            CheckListSetPollRet::WaitUntil(now) => now,
            ret => {
                error!("{ret:?}");
                unreachable!()
            }
        };
        let now = set_handle_permission(&mut state.local.checklist_set, &mut turn_server, now);
        error!("{state:?}");

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = set_handle_tcp_connect(
            &mut state.local.checklist_set,
            &mut turn_server,
            local_tcp_addr,
            now,
        );

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Waiting);
        let check_id = check.conncheck_id;

        // perform one tick which will start a connectivity check with the peer
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);
        let turn_server = response.take_turn_server().unwrap();
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        // should have resulted in a nomination and therefore a triggered check (always a new
        // check in our implementation)
        let nominate_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        let pair = nominate_check.pair.clone();
        let check_id = nominate_check.conncheck_id;
        assert!(state.local_list().pairs.is_triggered(&pair));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will perform the nomination check
        let now = wait_advance(&mut state.local.checklist_set, now);
        let mut response =
            send_next_check_and_response(&state.local.peer, &state.remote).turn_server(turn_server);
        response.perform(&mut state.local.checklist_set, now);
        let mut turn_server = response.take_turn_server().unwrap();

        error!("nominated id {check_id:?}");
        let nominate_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Succeeded);

        // check list is done
        assert_eq!(state.local_list().state(), CheckListState::Completed);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one final tick attempt which should end the processing
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));

        let now = wait_advance(&mut state.local.checklist_set, now);
        set_handle_channel_bind(&mut state.local.checklist_set, &mut turn_server, now);

        state.local.checklist_set.close(now);

        // no RemoveSocket until the TURN DELETE is handled
        let now = wait_advance(&mut state.local.checklist_set, now);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let checklist_id = transmit.checklist_id;
        let transmit = turn_server.recv(transmit.transmit, now).unwrap().build();
        let transmit = Transmit::new(
            Data::from(transmit.data.as_slice()),
            transmit.transport,
            transmit.from,
            transmit.to,
        );
        let reply =
            state
                .local
                .checklist_set
                .incoming_data(checklist_id, 1, transmit, now, &mut None);
        assert!(reply.handled);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport,
            local_addr: remove_local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(transport, turn_server.transport());
        assert_eq!(remove_local_addr, local_addr);

        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    fn wait_advance(set: &mut ConnCheckListSet, now: Instant) -> Instant {
        let CheckListSetPollRet::WaitUntil(next) = set.poll(now) else {
            unreachable!();
        };
        assert!(next > now);
        next
    }

    #[test]
    fn timing_advance() {
        let _log = crate::tests::test_init_log();
        for ta in [Duration::from_millis(10), Duration::from_secs(1)] {
            let mut state = FineControl::builder().build();
            state.local.checklist_set.set_timing_advance(ta);
            let mut now = Instant::ZERO;
            assert_eq!(state.local.component_id, 1);

            let local2 = Peer::builder()
                .foundation("1")
                .component_id(1)
                .priority(state.local.peer.candidate.priority - 1)
                .local_addr("127.0.0.2:3".parse().unwrap())
                .build();
            state
                .local_list()
                .add_local_candidate(local2.candidate.clone());

            let pair1 = CandidatePair::new(
                state.local.peer.candidate.clone(),
                state.remote.candidate.clone(),
            );
            let check = state
                .local_list()
                .pairs
                .matching_check(&pair1, Nominate::False)
                .unwrap();
            assert_eq!(check.state(), CandidatePairState::Frozen);

            let pair2 =
                CandidatePair::new(local2.candidate.clone(), state.remote.candidate.clone());
            let check = state
                .local_list()
                .pairs
                .matching_check(&pair2, Nominate::False)
                .unwrap();
            assert_eq!(check.state(), CandidatePairState::Frozen);

            let CheckListSetPollRet::Event {
                checklist_id: _,
                event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
            } = state.local.checklist_set.poll(now)
            else {
                unreachable!();
            };
            let mut pending_checks = vec![];
            for pair in [&pair1, &pair2] {
                let check = state
                    .local_list()
                    .pairs
                    .matching_check(pair, Nominate::False)
                    .unwrap();
                assert!(
                    [CandidatePairState::Waiting, CandidatePairState::InProgress]
                        .contains(&check.state())
                );
                let check_id = check.conncheck_id;

                // perform one tick which will start a connectivity check with the peer
                let mut response = send_next_check_and_response2(pair.local.clone(), &state.remote);
                let transmit = response.send(&mut state.local.checklist_set, now);

                let check = state.local_list().pairs.check_by_id(check_id).unwrap();
                assert_eq!(check.state(), CandidatePairState::InProgress);
                pending_checks.push((response, transmit));
                let new_now = wait_advance(&mut state.local.checklist_set, now);
                assert_eq!(new_now - now, ta);
                now = new_now;
            }
            for (mut response, transmit) in pending_checks {
                response.response(&mut state.local.checklist_set, transmit, now);
            }

            let CheckListSetPollRet::Event {
                checklist_id: _,
                event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
            } = state.local.checklist_set.poll(now)
            else {
                unreachable!();
            };

            state.check_nomination(&pair1, now);

            state.local.checklist_set.close(now);

            let CheckListSetPollRet::RemoveSocket {
                checklist_id: _,
                component_id: 1,
                transport: TransportType::Udp,
                local_addr,
                remote_addr: _,
            } = state.local.checklist_set.poll(now)
            else {
                unreachable!();
            };
            assert_eq!(local_addr, pair1.local.base_address);

            let CheckListSetPollRet::RemoveSocket {
                checklist_id: _,
                component_id: 1,
                transport: TransportType::Udp,
                local_addr,
                remote_addr: _,
            } = state.local.checklist_set.poll(now)
            else {
                unreachable!();
            };
            assert_eq!(local_addr, pair2.local.base_address);
            let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
                unreachable!();
            };
        }
    }

    #[test]
    fn conncheck_request_retransmit_timings() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        state
            .local
            .checklist_set
            .set_request_retransmits(RequestRto::from_parts(
                Duration::from_secs(1),
                Duration::from_secs(2),
                4,
                Duration::from_secs(4),
            ));
        state.local_list().end_of_local_candidates();
        state.local_list().end_of_remote_candidates();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let initial_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Frozen);
        let check_id = initial_check.conncheck_id;

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let mut now = Instant::ZERO;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // send the conncheck (unanswered)
        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));
        state.local.checklist_set.poll_transmit(now).unwrap();
        let new_now = wait_advance(&mut state.local.checklist_set, now);
        let new_now = wait_advance(&mut state.local.checklist_set, new_now);
        assert_eq!(new_now - now, Duration::from_secs(1));
        now = new_now;

        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::InProgress);

        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));
        state.local.checklist_set.poll_transmit(now).unwrap();
        let new_now = wait_advance(&mut state.local.checklist_set, now);
        let new_now = wait_advance(&mut state.local.checklist_set, new_now);
        assert_eq!(new_now - now, Duration::from_secs(2));
        now = new_now;

        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));
        state.local.checklist_set.poll_transmit(now).unwrap();
        let new_now = wait_advance(&mut state.local.checklist_set, now);
        let new_now = wait_advance(&mut state.local.checklist_set, new_now);
        assert_eq!(new_now - now, Duration::from_secs(2));
        now = new_now;

        let set_ret = state.local.checklist_set.poll(now);
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));
        state.local.checklist_set.poll_transmit(now).unwrap();
        let new_now = wait_advance(&mut state.local.checklist_set, now);
        let new_now = wait_advance(&mut state.local.checklist_set, new_now);
        assert_eq!(new_now - now, Duration::from_secs(4));
        now = new_now;

        let CheckListSetPollRet::Completed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };

        let initial_check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(initial_check.state(), CandidatePairState::Failed);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(1, ComponentConnectionState::Failed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_trickle_ice_controlled_renomination() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder()
            .trickle_ice(true)
            .controlling(false)
            .build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with no candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let local_candidate = state.local.peer.candidate.clone();
        let local_ipv6_addr = "[f8e0::1]:8".parse().unwrap();
        let mut local_candidate2 = state.local.peer.candidate.clone();
        local_candidate2.address = local_ipv6_addr;
        local_candidate2.base_address = local_ipv6_addr;
        local_candidate2.priority -= 1;
        local_candidate2.foundation = "ipv6".to_owned();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        state
            .local_list()
            .add_local_candidate(local_candidate2.clone());

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with only a local candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let remote_candidate = state.remote.candidate.clone();
        let mut remote_candidate2 = state.remote.candidate.clone();
        let remote_ipv6_addr = "[f8e0::2]:9".parse().unwrap();
        remote_candidate2.address = remote_ipv6_addr;
        remote_candidate2.base_address = remote_ipv6_addr;
        remote_candidate2.priority -= 1;
        remote_candidate2.foundation = "ipv6".to_owned();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());

        // adding one local and one remote candidate that can be paired should have generated
        // the relevant waiting check. Not frozen because there is not other check with the
        // same foundation that already exists
        let ipv4_pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let ipv6_pair = CandidatePair::new(local_candidate2.clone(), remote_candidate2.clone());
        let check = state
            .local_list()
            .pairs
            .matching_check(&ipv4_pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Waiting);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        state.local_list().dump_check_state();

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(
            state.local.peer.local_credentials.clone().unwrap().into(),
            IntegrityAlgorithm::Sha1,
        );
        let mut remote_agent = StunAgent::builder(
            state.remote.candidate.transport_type,
            state.remote.candidate.base_address,
        )
        .build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, state.local.peer.candidate.address);
        assert!(response.has_class(MessageClass::Success));

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&ipv4_pair, now);

        let recv = [8; 9];
        state.recv_data(recv, now);

        // peer renominates a different candidate
        state
            .local_list()
            .add_remote_candidate(remote_candidate2.clone());
        let mut remote_agent =
            StunAgent::builder(state.remote.candidate.transport_type, remote_ipv6_addr).build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            local_ipv6_addr,
            true,
            true,
            now,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, local_candidate2.address);
        assert!(response.has_class(MessageClass::Success));

        let recv = [12; 5];
        state.recv_data_with_pair(&ipv6_pair, recv, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, ipv4_pair.local.base_address);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, ipv6_pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    /// A controlled agent behind a NAT: every check it sends succeeds with an
    /// XOR-MAPPED-ADDRESS that differs from its local base address, so each success's valid
    /// pair folds into the peer-reflexive pair discovered by the first success
    /// (RFC 8445 7.2.5.3.2 case 2).  When the controlling peer then nominates
    /// (USE-CANDIDATE), the triggered nominating check's success takes the same fold path:
    /// the nomination must carry over to the pair added to the valid list
    /// (RFC 8445 7.2.5.3.4) instead of being dropped because the folded-into check never
    /// had the nominate flag.
    #[test]
    fn conncheck_controlled_nomination_nat_mapped_address() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().controlling(false).build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        // The NAT-mapped address the remote reports in every check response: same local
        // socket (base address), different address on the wire.
        let nat_mapped: SocketAddr = "192.0.2.7:7000".parse().unwrap();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // The ordinary check succeeds with the NAT-mapped address: the valid pair is the
        // peer-reflexive pair, recorded through check_success() case 3.
        send_next_check_and_response(&state.local.peer, &state.remote)
            .response_address(nat_mapped)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        // The STUN agent validated the peer's address (the response source) on the
        // check's agent when it processed the success response.  The reported
        // NAT-mapped address is our local address as seen by the peer and is never
        // part of the validated-peer set.
        let agent_id = check.agent_id().unwrap();
        let peer_addr = state.remote.candidate.address;
        let agent = state.local_list().agents.agent_by_id(agent_id).unwrap();
        assert!(agent.is_validated_peer(peer_addr));
        assert!(!agent.is_validated_peer(nat_mapped));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        // The controlling peer nominates: its Binding request with USE-CANDIDATE produces
        // a triggered nominating check on the same pair.
        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(
            state.local.peer.local_credentials.clone().unwrap().into(),
            IntegrityAlgorithm::Sha1,
        );
        let mut remote_agent = StunAgent::builder(
            state.remote.candidate.transport_type,
            state.remote.candidate.base_address,
        )
        .build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert!(response.has_class(MessageClass::Success));

        let now = wait_advance(&mut state.local.checklist_set, now);

        // The triggered nominating check runs and succeeds with the same NAT-mapped
        // address, so its valid pair folds into the existing peer-reflexive check
        // (check_success() case 2) — the nomination must survive the fold.
        let nominate_check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(nominate_check.state(), CandidatePairState::Waiting);
        let nominate_check_pair = nominate_check.pair.clone();
        assert!(state.local_list().pairs.is_triggered(&nominate_check_pair));

        send_next_check_and_response(&state.local.peer, &state.remote)
            .response_address(nat_mapped)
            .perform(&mut state.local.checklist_set, now);

        // The nomination completed: the checklist is done and the selected pair is the
        // peer-reflexive (NAT-mapped) valid pair on the same local socket.  (The check
        // that carried the nomination is the folded-into peer-reflexive one; the triggered
        // check itself is pruned with the rest of the component's checks on completion.)
        assert_eq!(state.local_list().state(), CheckListState::Completed);
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(selected_pair.candidate_pair.local.address, nat_mapped);
        assert_eq!(
            selected_pair.candidate_pair.local.base_address,
            pair.local.base_address
        );
        assert_eq!(
            selected_pair.candidate_pair.remote.address,
            pair.remote.address
        );
        // The surviving peer-reflexive check (the one the nomination folded into)
        // likewise has only the peer's address validated on its agent.
        let existing_check = state
            .local_list()
            .pairs
            .matching_check(&selected_pair.candidate_pair, Nominate::DontCare)
            .unwrap();
        let agent_id = existing_check.agent_id().unwrap();
        let agent = state.local_list().agents.agent_by_id(agent_id).unwrap();
        assert!(agent.is_validated_peer(pair.remote.address));
        assert!(!agent.is_validated_peer(nat_mapped));
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));
    }

    #[test]
    fn conncheck_ice_lite_controlled() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder()
            .ice_lite(true)
            .controlling(false)
            .build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with no candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let local_candidate = state.local.peer.candidate.clone();
        let local_ipv6_addr = "[f8e0::1]:8".parse().unwrap();
        let mut local_candidate2 = state.local.peer.candidate.clone();
        local_candidate2.address = local_ipv6_addr;
        local_candidate2.base_address = local_ipv6_addr;
        local_candidate2.priority -= 1;
        local_candidate2.foundation = "ipv6".to_owned();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        state
            .local_list()
            .add_local_candidate(local_candidate2.clone());

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with only local candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        //let remote_candidate = state.remote.candidate.clone();
        let mut remote_candidate2 = state.remote.candidate.clone();
        let remote_ipv6_addr = "[f8e0::2]:9".parse().unwrap();
        remote_candidate2.address = remote_ipv6_addr;
        remote_candidate2.base_address = remote_ipv6_addr;
        remote_candidate2.priority -= 1;
        remote_candidate2.foundation = "ipv6".to_owned();

        // adding one local and one remote candidate that can be paired should have generated
        // the relevant waiting check. Not frozen because there is not other check with the
        // same foundation that already exists
        let ipv4_pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let ipv6_pair = CandidatePair::new(local_candidate2.clone(), remote_candidate2.clone());

        state.local_list().dump_check_state();

        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(
            state.local.peer.local_credentials.clone().unwrap().into(),
            IntegrityAlgorithm::Sha1,
        );
        let mut remote_agent = StunAgent::builder(
            state.remote.candidate.transport_type,
            state.remote.candidate.base_address,
        )
        .build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one final tick attempt which should end the processing
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, state.local.peer.candidate.address);
        assert!(response.has_class(MessageClass::Success));

        let now = wait_advance(&mut state.local.checklist_set, now);

        let recv = [8; 9];
        state.recv_data(recv, now);

        // peer renominates a different candidate
        state
            .local_list()
            .add_remote_candidate(remote_candidate2.clone());
        let mut remote_agent =
            StunAgent::builder(state.remote.candidate.transport_type, remote_ipv6_addr).build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            local_ipv6_addr,
            true,
            true,
            now,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);
        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, local_candidate2.address);
        assert!(response.has_class(MessageClass::Success));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let recv = [12; 5];
        state.recv_data_with_pair(&ipv6_pair, recv, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, ipv4_pair.local.base_address);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, ipv6_pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn conncheck_ice_lite_ignores_wrong_credentials() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder()
            .ice_lite(true)
            .controlling(false)
            .build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        // Don't generate any initial checks as they should be done as candidates are added to
        // the checklist
        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with no candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());

        let set_ret = state.local.checklist_set.poll(now);
        // a checklist with only local candidates has nothing to do
        assert!(matches!(set_ret, CheckListSetPollRet::WaitUntil(_)));

        // adding one local and one remote candidate that can be paired should have generated
        // the relevant waiting check. Not frozen because there is not other check with the
        // same foundation that already exists
        let ipv4_pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );

        state.local_list().dump_check_state();

        let correct_credentials = state.local.peer.local_credentials.clone().unwrap();
        let wrong_user = Credentials::new(
            correct_credentials.ufrag.clone() + "wrong",
            correct_credentials.passwd.clone(),
        );
        state.remote.remote_credentials = Some(wrong_user.clone());
        let mut remote_agent = StunAgent::builder(
            state.remote.candidate.transport_type,
            state.remote.candidate.base_address,
        )
        .build();
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let mut ignorable = None;
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut ignorable,
        );
        assert!(reply.handled);
        assert!(ignorable.is_some());
        let ignorable = ignorable.unwrap();
        state.local.checklist_set.send_ignorable_error(ignorable);

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        assert!(state.local.checklist_set.poll_transmit(now).is_none());

        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(wrong_user.into(), IntegrityAlgorithm::Sha1);

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1)
        ));
        assert!(remote_agent.handle_stun_message_with_time(&response, transmit.transmit.from, now));
        assert_eq!(transmit.transmit.from, state.local.peer.candidate.address);
        assert!(response.has_class(MessageClass::Error));

        let wrong_password = Credentials::new(
            correct_credentials.ufrag.clone(),
            correct_credentials.passwd.clone() + "wrong",
        );
        state.remote.remote_credentials = Some(wrong_password.clone());
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let mut ignorable = None;
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut ignorable,
        );
        assert!(reply.handled);
        assert!(ignorable.is_some());
        let ignorable = ignorable.unwrap();
        state.local.checklist_set.send_ignorable_error(ignorable);

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        assert!(state.local.checklist_set.poll_transmit(now).is_none());

        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(wrong_password.into(), IntegrityAlgorithm::Sha1);

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response),
            Err(ValidateError::IntegrityFailed),
        ));
        assert_eq!(transmit.transmit.from, state.local.peer.candidate.address);
        assert!(response.has_class(MessageClass::Error));

        state.remote.remote_credentials = Some(correct_credentials.clone());
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            state.local.peer.candidate.address,
            true,
            true,
            now,
        );
        let mut ignorable = None;
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut ignorable,
        );
        assert!(reply.handled);
        assert!(ignorable.is_none());

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            unreachable!();
        };
        assert!(state.local.checklist_set.poll_transmit(now).is_none());

        let mut local_auth = ShortTermAuth::new();
        local_auth.set_credentials(correct_credentials.into(), IntegrityAlgorithm::Sha1);

        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        trace!("received: {response}");
        assert!(matches!(
            local_auth.validate_incoming_message(&response).unwrap(),
            Some(IntegrityAlgorithm::Sha1),
        ));
        assert_eq!(transmit.transmit.from, state.local.peer.candidate.address);
        assert!(response.has_class(MessageClass::Success));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::SelectedPair(_cid, _selected_pair),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Completed),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one final tick attempt which should end the processing
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Completed
        ));
        let now = wait_advance(&mut state.local.checklist_set, now);

        let recv = [8; 9];
        state.recv_data(recv, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, ipv4_pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn consent_revocation_returns_403_on_incoming_binding_request() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check_id = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap()
            .conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let c = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(c.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state
            .local
            .checklist_set
            .revoke_local_consent(state.local.checklist_id, 1);

        let (mut remote_agent, _remote_auth, _local_auth) = state.remote.stun_agent();
        let local_addr = state.local.peer.candidate.base_address;
        let transmit = remote_generate_check(
            &state.remote,
            &mut remote_agent,
            local_addr,
            false,
            false,
            now,
        );

        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.handled);

        let Some(transmit) = state.local.checklist_set.poll_transmit(now) else {
            panic!("Expected a 403 error response transmit");
        };
        let response = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(response.has_class(MessageClass::Error));
        let error_code = response.attribute::<ErrorCode>().unwrap().code();
        assert_eq!(error_code, ErrorCode::FORBIDDEN);
    }

    #[test]
    fn consent_revocation_drops_application_data() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check_id = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap()
            .conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let c = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(c.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state
            .local
            .checklist_set
            .revoke_local_consent(state.local.checklist_id, 1);

        let non_stun_data = vec![0x00, 0x01, 0x02, 0x03];
        let transmit = Transmit::new(
            non_stun_data,
            TransportType::Udp,
            state.remote.candidate.address,
            state.local.peer.candidate.address,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            1,
            transmit,
            now,
            &mut None,
        );

        assert!(reply.handled);
        assert!(reply.data.is_none());
    }

    #[test]
    fn check_success_validates_peer() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;

        let local_addr = state.local.peer.candidate.address;
        let peer_addr = state.remote.candidate.address;
        let non_stun_data = vec![0x00, 0x01, 0x02, 0x03];

        // No STUN exchange has taken place yet, so the peer is not validated and
        // non-STUN data from the peer is dropped.
        let transmit = Transmit::new(
            non_stun_data.clone(),
            TransportType::Udp,
            peer_addr,
            local_addr,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            state.local.component_id,
            transmit,
            now,
            &mut None,
        );
        assert!(reply.data.is_none());
        assert!(state.local_list().poll_recv().is_none());

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check_id = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap()
            .conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // We initiate the connectivity check.  The STUN agent validates the peer's
        // address (the response source) on the check's agent when it processes the
        // success response, which is what opens the non-STUN data gate.
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let c = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(c.state(), CandidatePairState::Succeeded);
        let agent_id = c.agent_id().unwrap();
        let agent = state.local_list().agents.agent_by_id(agent_id).unwrap();
        // Only the peer's address is a validated peer; the local address (the
        // XOR-MAPPED-ADDRESS in this unmapped case) is never added to the set.
        assert!(agent.is_validated_peer(peer_addr));
        assert!(!agent.is_validated_peer(local_addr));

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // Now non-STUN data from the peer is accepted.
        let transmit = Transmit::new(
            non_stun_data.clone(),
            TransportType::Udp,
            peer_addr,
            local_addr,
        );
        let reply = state.local.checklist_set.incoming_data(
            state.local.checklist_id,
            state.local.component_id,
            transmit,
            now,
            &mut None,
        );
        let Some(data) = &reply.data else {
            unreachable!("data from validated peer was dropped");
        };
        assert_eq!(data.data, non_stun_data);
    }

    #[test]
    fn consent_check_send_via_add_consent_check() {
        let _log = crate::tests::test_init_log();
        let mut set = ConnCheckListSet::builder(42, true).build();

        let cl_id = set.new_list();
        let cl = set.mut_list(cl_id).unwrap();
        cl.add_component(1);

        let local_creds = Credentials::new("lufrag".into(), "lpwd".into());
        let remote_creds = Credentials::new("rufrag".into(), "rpwd".into());

        cl.set_local_credentials(local_creds.clone());
        cl.set_remote_credentials(remote_creds.clone());

        let local_addr: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let remote_addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let local_cand =
            Candidate::builder(1, CandidateType::Host, TransportType::Udp, "0", local_addr)
                .priority(1234)
                .build();

        cl.add_local_candidate(local_cand.clone());
        let _ = cl;

        let now = Instant::ZERO;
        loop {
            match set.poll(now) {
                CheckListSetPollRet::WaitUntil(_) => break,
                CheckListSetPollRet::Event { .. } => {}
                other => panic!("expected event or WaitUntil, got {other:?}"),
            }
        }

        let request = generate_binding_request(
            1234,
            false,
            true,
            42,
            local_creds.clone(),
            remote_creds.clone(),
        )
        .unwrap();

        let request_msg = Message::from_bytes(&request).unwrap();
        assert!(request_msg.has_method(BINDING));
        assert!(request_msg.has_class(MessageClass::Request));

        set.add_consent_check(local_cand, cl_id, 1, request.to_vec(), remote_addr);

        match set.poll(now) {
            CheckListSetPollRet::WaitUntil(_) => {}
            other => panic!("expected WaitUntil after add_consent_check, got {other:?}"),
        }

        let Some(transmit) = set.poll_transmit(now) else {
            panic!("Expected a consent check transmit");
        };

        let tx_msg = Message::from_bytes(&transmit.transmit.data).unwrap();
        assert!(tx_msg.has_method(BINDING));
        assert!(tx_msg.has_class(MessageClass::Request));
        assert_eq!(transmit.transmit.to, remote_addr);

        let request_data = &transmit.transmit.data;
        let request_msg2 = Message::from_bytes(request_data).unwrap();
        let mut response = Message::builder_success(&request_msg2, MessageWriteVec::new());

        response
            .add_message_integrity(
                &MessageIntegrityCredentials::ShortTerm(remote_creds.clone().into()),
                IntegrityAlgorithm::Sha1,
            )
            .unwrap();
        response.add_fingerprint().unwrap();
        let response_data = response.finish();

        let response_tx = Transmit::new(response_data, TransportType::Udp, remote_addr, local_addr);
        let reply = set.incoming_data(cl_id, 1, response_tx, now, &mut None);
        assert!(reply.handled);

        match set.poll(now) {
            CheckListSetPollRet::Event {
                event: ConnCheckEvent::ConsentResponseReceived(cid, revoked),
                ..
            } => {
                assert_eq!(cid, 1);
                assert!(
                    !revoked,
                    "Expected consent refreshed (success), not revoked"
                );
            }
            other => panic!("Expected ConsentResponseReceived, got {other:?}"),
        }
    }

    #[test]
    fn consent_check_receive_403_drains_response() {
        let _log = crate::tests::test_init_log();
        let mut set = ConnCheckListSet::builder(42, true).build();

        let cl_id = set.new_list();
        let cl = set.mut_list(cl_id).unwrap();
        cl.add_component(1);

        let local_creds = Credentials::new("lufrag".into(), "lpwd".into());
        let remote_creds = Credentials::new("rufrag".into(), "rpwd".into());

        cl.set_local_credentials(local_creds.clone());
        cl.set_remote_credentials(remote_creds.clone());

        let local_addr: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let remote_addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let local_cand =
            Candidate::builder(1, CandidateType::Host, TransportType::Udp, "0", local_addr)
                .priority(1234)
                .build();

        cl.add_local_candidate(local_cand.clone());
        let _ = cl;

        let now = Instant::ZERO;
        loop {
            match set.poll(now) {
                CheckListSetPollRet::WaitUntil(_) => break,
                CheckListSetPollRet::Event { .. } => {}
                other => panic!("expected event or WaitUntil, got {other:?}"),
            }
        }

        let request = generate_binding_request(
            1234,
            false,
            true,
            42,
            local_creds.clone(),
            remote_creds.clone(),
        )
        .unwrap();

        set.add_consent_check(local_cand, cl_id, 1, request.to_vec(), remote_addr);

        match set.poll(now) {
            CheckListSetPollRet::WaitUntil(_) => {}
            other => panic!("expected WaitUntil after add_consent_check, got {other:?}"),
        }

        let Some(transmit) = set.poll_transmit(now) else {
            panic!("Expected a consent check transmit");
        };
        assert_eq!(transmit.transmit.to, remote_addr);

        let request_data = &transmit.transmit.data;
        let request_msg2 = Message::from_bytes(request_data).unwrap();
        let mut response = Message::builder_error(&request_msg2, MessageWriteVec::new());
        let error_code = ErrorCode::builder(ErrorCode::FORBIDDEN).build().unwrap();
        response.add_attribute(&error_code).unwrap();
        response
            .add_message_integrity(
                &MessageIntegrityCredentials::ShortTerm(remote_creds.clone().into()),
                IntegrityAlgorithm::Sha1,
            )
            .unwrap();
        response.add_fingerprint().unwrap();
        let response_data = response.finish();

        let response_tx = Transmit::new(response_data, TransportType::Udp, remote_addr, local_addr);
        let reply = set.incoming_data(cl_id, 1, response_tx, now, &mut None);
        assert!(reply.handled);

        match set.poll(now) {
            CheckListSetPollRet::Event {
                event: ConnCheckEvent::ConsentResponseReceived(cid, revoked),
                ..
            } => {
                assert_eq!(cid, 1);
                assert!(revoked, "Expected consent revoked (403 response)");
            }
            other => panic!("Expected ConsentResponseReceived, got {other:?}"),
        }
    }

    #[test]
    fn tie_breaker_accessor() {
        let set = ConnCheckListSet::builder(42, true).build();
        assert_eq!(set.tie_breaker(), 42);
    }

    fn consent_check_tcp_set(
        local_addr: SocketAddr,
        local_creds: Credentials,
        remote_creds: Credentials,
    ) -> (ConnCheckListSet, usize, Candidate) {
        let mut set = ConnCheckListSet::builder(42, true).build();
        let cl_id = set.new_list();
        let cl = set.mut_list(cl_id).unwrap();
        cl.add_component(1);
        cl.set_local_credentials(local_creds);
        cl.set_remote_credentials(remote_creds);

        let local_cand =
            Candidate::builder(1, CandidateType::Host, TransportType::Tcp, "0", local_addr)
                .priority(1234)
                .tcp_type(TcpType::Active)
                .base_address(local_addr)
                .build();
        (set, cl_id, local_cand)
    }

    fn poll_until_closed(set: &mut ConnCheckListSet, now: Instant) -> Vec<CheckListSetSocket> {
        let mut removed = Vec::new();
        loop {
            match set.poll(now) {
                CheckListSetPollRet::RemoveSocket {
                    checklist_id,
                    component_id,
                    transport,
                    local_addr,
                    remote_addr,
                } => removed.push(CheckListSetSocket {
                    checklist_id,
                    component_id,
                    transport,
                    local_addr,
                    remote_addr,
                }),
                CheckListSetPollRet::Closed => break,
                CheckListSetPollRet::Completed | CheckListSetPollRet::Event { .. } => (),
                other => panic!("unexpected poll return {other:?}"),
            }
        }
        removed
    }

    #[test]
    fn consent_check_tcp_agent_has_remote_address() {
        let _log = crate::tests::test_init_log();
        let local_creds = Credentials::new("lufrag".into(), "lpwd".into());
        let remote_creds = Credentials::new("rufrag".into(), "rpwd".into());
        let local_addr: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let remote_addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let (mut set, cl_id, local_cand) =
            consent_check_tcp_set(local_addr, local_creds.clone(), remote_creds.clone());
        let now = Instant::ZERO;

        let request = generate_binding_request(1234, false, true, 42, local_creds, remote_creds)
            .unwrap()
            .to_vec();
        set.add_consent_check(local_cand, cl_id, 1, request, remote_addr);

        let cl = set.mut_list(cl_id).unwrap();
        assert_eq!(cl.agents.agents.len(), 1);
        let agent = &cl.agents.agents[0].agent;
        assert_eq!(agent.transport(), TransportType::Tcp);
        assert_eq!(agent.local_addr(), local_addr);
        assert_eq!(agent.remote_addr(), Some(remote_addr));

        let Some(transmit) = set.poll_transmit(now) else {
            panic!("Expected a consent check transmit");
        };
        assert_eq!(transmit.transmit.transport, TransportType::Tcp);
        assert_eq!(transmit.transmit.from, local_addr);
        assert_eq!(transmit.transmit.to, remote_addr);

        // closing must not panic and must remove the socket the agent was using.
        set.close(now);
        let removed = poll_until_closed(&mut set, now);
        assert!(removed.iter().any(|socket| {
            socket.transport == TransportType::Tcp
                && socket.local_addr == local_addr
                && socket.remote_addr == remote_addr
        }));
    }

    #[test]
    fn consent_check_tcp_reuses_existing_agent() {
        let _log = crate::tests::test_init_log();
        let local_creds = Credentials::new("lufrag".into(), "lpwd".into());
        let remote_creds = Credentials::new("rufrag".into(), "rpwd".into());
        let local_addr: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let remote_addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let (mut set, cl_id, local_cand) =
            consent_check_tcp_set(local_addr, local_creds.clone(), remote_creds.clone());
        let now = Instant::ZERO;

        // the agent that the TCP connectivity check would have created for the selected pair.
        let cl = set.mut_list(cl_id).unwrap();
        let (conncheck_agent_id, _) =
            cl.agents
                .add_agent_for_5tuple(TransportType::Tcp, local_addr, remote_addr, None);

        for _ in 0..3 {
            let request = generate_binding_request(
                1234,
                false,
                true,
                42,
                local_creds.clone(),
                remote_creds.clone(),
            )
            .unwrap()
            .to_vec();
            set.add_consent_check(local_cand.clone(), cl_id, 1, request, remote_addr);
            assert!(set.poll_transmit(now).is_some());
        }

        // consent checks must reuse the agent for the same 5-tuple instead of adding a new agent
        // for every check.
        let cl = set.mut_list(cl_id).unwrap();
        assert_eq!(cl.agents.agents.len(), 1);
        assert_eq!(cl.agents.agents[0].id, conncheck_agent_id);

        // a different remote peer requires a different TCP agent.
        let other_remote: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let request = generate_binding_request(1234, false, true, 42, local_creds, remote_creds)
            .unwrap()
            .to_vec();
        set.add_consent_check(local_cand, cl_id, 1, request, other_remote);
        let cl = set.mut_list(cl_id).unwrap();
        assert_eq!(cl.agents.agents.len(), 2);
        assert_eq!(cl.agents.agents[1].agent.remote_addr(), Some(other_remote));
    }

    #[test]
    fn restart_single_check_change_credentials() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&pair, now);
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        let nominated_id = check.conncheck_id;

        let data = [8; 9];
        state.recv_data(data, now);

        let restart = RestartStreamConfig::new();
        let remove = state.local_list().restart(&restart);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);
        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);
        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);

        // the existing nominated check should still exist as existing data is sent using this pair
        // while the restart is in progress.
        let check = state
            .local_list()
            .pairs
            .previous_nominated_pairs
            .iter()
            .find(|check| check.pair == pair && check.nominate)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        assert_eq!(nominated_id, check.conncheck_id);

        let data = [22; 6];
        state.recv_data_with_pair(&pair, data, now);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&pair, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn restart_change_nominated_pair() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&pair, now);
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        let nominated_id = check.conncheck_id;

        let data = [8; 9];
        state.recv_data(data, now);

        let restart = RestartStreamConfig::new().set_remove_local_candidates(true);
        let remove = state.local_list().restart(&restart);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);
        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);

        // change the addresses
        state.remote.candidate.address.set_port(42);
        state.remote.candidate.base_address.set_port(42);
        let remote_candidate = state.remote.candidate.clone();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());
        state.local.peer.candidate.address.set_port(50);
        state.local.peer.candidate.base_address.set_port(50);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        let new_pair = CandidatePair::new(local_candidate, remote_candidate);

        // the existing nominated check should still exist as existing data is sent using this pair
        // while the restart is in progress.
        let check = state
            .local_list()
            .pairs
            .previous_nominated_pairs
            .iter()
            .find(|check| check.pair == pair && check.nominate)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        assert_eq!(nominated_id, check.conncheck_id);

        let data = [22; 6];
        state.recv_data_with_pair(&pair, data, now);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&new_pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&new_pair, now);

        // previously nominated pair's socket is kept alive for the grace period
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::WaitUntil(_)
        ));
        let now = now + SOCKET_GRACE_PERIOD;
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, new_pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn restart_new_remote_candidate_before_restart() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        state.local_list().end_of_local_candidates();
        state.local_list().end_of_remote_candidates();

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&pair, now);
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::True)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        let nominated_id = check.conncheck_id;

        let data = [8; 9];
        state.recv_data(data, now);

        // change the addresses
        state.remote.candidate.address.set_port(42);
        state.remote.candidate.base_address.set_port(42);
        let remote_candidate = state.remote.candidate.clone();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());

        let restart = RestartStreamConfig::new().set_remove_local_candidates(true);
        let remove = state.local_list().restart(&restart);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);

        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);

        state.local.peer.candidate.address.set_port(50);
        state.local.peer.candidate.base_address.set_port(50);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        let new_pair = CandidatePair::new(local_candidate, remote_candidate);

        // the existing nominated check should still exist as existing data is sent using this pair
        // while the restart is in progress.
        let check = state
            .local_list()
            .pairs
            .previous_nominated_pairs
            .iter()
            .find(|check| check.pair == pair && check.nominate)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);
        assert_eq!(nominated_id, check.conncheck_id);

        let data = [22; 6];
        state.recv_data_with_pair(&pair, data, now);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&new_pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick which will start a connectivity check with the peer
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        state.check_nomination(&new_pair, now);

        // previously nominated pair's socket is kept alive for the grace period
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::WaitUntil(_)
        ));
        let now = now + SOCKET_GRACE_PERIOD;
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair.local.base_address);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, new_pair.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn restart_keep_local_candidates_with_in_progress_checks() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let mut now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);

        let local2 = Peer::builder()
            .foundation("1")
            .component_id(1)
            .priority(state.local.peer.candidate.priority - 1)
            .local_addr("127.0.0.2:3".parse().unwrap())
            .build();
        state
            .local_list()
            .add_local_candidate(local2.candidate.clone());

        let pair1 = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let pair2 = CandidatePair::new(local2.candidate.clone(), state.remote.candidate.clone());
        for pair in [&pair1, &pair2] {
            let check = state
                .local_list()
                .pairs
                .matching_check(pair, Nominate::False)
                .unwrap();
            assert_eq!(check.state(), CandidatePairState::Frozen);
        }

        // Restart before any pair has been nominated.  All the existing checks are removed but
        // the local candidates (and so the STUN agents and sockets they reference) are retained.
        let restart = RestartStreamConfig::new();
        assert!(!restart.remove_local_candidates());
        let remove = state.local_list().restart(&restart);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);
        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);
        let remote_candidate = state.remote.candidate.clone();
        state.local_list().add_remote_candidate(remote_candidate);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // the checks regenerated from the retained local candidates must still reference a
        // usable STUN agent.
        let mut pending_checks = vec![];
        for pair in [&pair1, &pair2] {
            let check = state
                .local_list()
                .pairs
                .matching_check(pair, Nominate::False)
                .unwrap();
            let check_id = check.conncheck_id;
            let mut response = send_next_check_and_response2(pair.local.clone(), &state.remote);
            let transmit = response.send(&mut state.local.checklist_set, now);
            let check = state.local_list().pairs.check_by_id(check_id).unwrap();
            assert_eq!(check.state(), CandidatePairState::InProgress);
            pending_checks.push((response, transmit));
            now = wait_advance(&mut state.local.checklist_set, now);
        }
        for (mut response, transmit) in pending_checks {
            response.response(&mut state.local.checklist_set, transmit, now);
        }

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        state.check_nomination(&pair1, now);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair1.local.base_address);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, pair2.local.base_address);
        let CheckListSetPollRet::Closed = state.local.checklist_set.poll(now) else {
            unreachable!();
        };
    }

    #[test]
    fn restart_regather_grace_period_defers_stale_socket_removal() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);
        let local1_addr = state.local.peer.candidate.base_address;

        // a second local candidate so there are multiple checks (and sockets) before the restart
        let local2 = Peer::builder()
            .foundation("1")
            .component_id(1)
            .priority(state.local.peer.candidate.priority - 1)
            .local_addr("127.0.0.2:3".parse().unwrap())
            .build();
        state
            .local_list()
            .add_local_candidate(local2.candidate.clone());

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick so the check (and the socket/agent backing it) exists, but do NOT
        // nominate: the restart below will leaves un-nominated stale checks behind.
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // A restart that re-gathers must not free the previous generation's local candidates
        // (and the sockets backing the checks) immediately; they are deferred until the
        // restarted checklist has completed (RFC 8445 Section 8.3.1).  The stale checks are
        // therefore NOT returned for immediate removal.
        let restart = RestartStreamConfig::new().set_remove_local_candidates(true);
        let remove = state.local_list().restart(&restart);
        assert!(remove.checks.is_empty());
        let stale = &state.local_list().stale_generation;
        assert_eq!(stale.generations.len(), 1);
        assert!(stale.generations[0].remove_at.is_none());
        assert_eq!(stale.generations[0].checks.len(), 3);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);

        // re-gathering continues:  the new generation's credentials and candidates arrive
        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);

        // change the addresses
        state.remote.candidate.address.set_port(42);
        state.remote.candidate.base_address.set_port(42);
        let remote_candidate = state.remote.candidate.clone();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());
        state.local.peer.candidate.address.set_port(50);
        state.local.peer.candidate.base_address.set_port(50);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        let new_pair = CandidatePair::new(local_candidate, remote_candidate);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&new_pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // the restarted checklist is still running:  the stale grace timers must NOT be
        // started before the next check list completion.
        assert!(
            state
                .local_list()
                .stale_generation
                .generations
                .iter()
                .all(|stale| stale.remove_at.is_none())
        );

        // perform one full check
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);

        // the restarted checklist completes with a new selected pair
        state.check_nomination(&new_pair, now);

        // only once the restarted checklist has completed, does the grace period
        // begin. Every stale candidate's timer is started
        assert!(
            state
                .local_list()
                .stale_generation
                .generations
                .iter()
                .all(|stale| stale.remove_at == Some(now + SOCKET_GRACE_PERIOD))
        );

        // the stale sockets are kept alive until the grace period elapses
        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::WaitUntil(_)
        ));

        // advancing past the grace period frees the deferred stale sockets
        let now = now + SOCKET_GRACE_PERIOD;
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local1_addr);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local2.candidate.base_address);

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, state.local.peer.candidate.base_address);

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Closed
        ));
    }

    #[test]
    fn restart_during_grace_period_keeps_earlier_stale_timers() {
        let _log = crate::tests::test_init_log();
        let mut state = FineControl::builder().build();
        let now = Instant::ZERO;
        assert_eq!(state.local.component_id, 1);
        let local1_addr = state.local.peer.candidate.base_address;

        // a second local candidate so there are multiple checks (and sockets) before the
        // first restart
        let local2 = Peer::builder()
            .foundation("1")
            .component_id(1)
            .priority(state.local.peer.candidate.priority - 1)
            .local_addr("127.0.0.2:3".parse().unwrap())
            .build();
        state
            .local_list()
            .add_local_candidate(local2.candidate.clone());

        let pair = CandidatePair::new(
            state.local.peer.candidate.clone(),
            state.remote.candidate.clone(),
        );
        let check = state
            .local_list()
            .pairs
            .matching_check(&pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // perform one tick so the check (and the socket/agent backing it) exists, but do NOT
        // nominate: the restart below therefore leaves un-nominated stale checks behind.
        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        // first re-gathering restart:  the previous generation's candidates are deferred,
        // each with its own not-yet-started grace timer
        let restart = RestartStreamConfig::new().set_remove_local_candidates(true);
        let remove = state.local_list().restart(&restart);
        assert!(remove.checks.is_empty());
        let stale = &state.local_list().stale_generation;
        assert_eq!(stale.generations.len(), 1);
        assert!(stale.generations[0].remove_at.is_none());
        assert_eq!(stale.generations[0].checks.len(), 3);
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);

        // re-gathering continues and the restarted checklist completes with a new selected
        // pair, arming the first generation's grace timers
        let remote_credentials = Credentials::new("ruser2".to_owned(), "rpass2".to_owned());
        state.set_remote_credentials(remote_credentials.clone());
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);

        // change the addresses
        state.remote.candidate.address.set_port(42);
        state.remote.candidate.base_address.set_port(42);
        let remote_candidate = state.remote.candidate.clone();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());
        state.local.peer.candidate.address.set_port(50);
        state.local.peer.candidate.base_address.set_port(50);
        let local_candidate = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate.clone());
        let new_pair = CandidatePair::new(local_candidate.clone(), remote_candidate);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&new_pair, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&new_pair, now);

        // the restarted checklist has completed. the first generation's grace timers have
        // started
        let remove_time = now + SOCKET_GRACE_PERIOD;
        assert!(
            state
                .local_list()
                .stale_generation
                .generations
                .iter()
                .all(|stale| stale.remove_at == Some(remove_time))
        );

        // second re-gathering restart during the first generation's grace period. It must
        // not change any of the existing stale socket timeres
        let remove = state.local_list().restart(&restart);
        assert!(remove.checks.is_empty());
        let stale = &state.local_list().stale_generation;
        assert_eq!(stale.generations.len(), 1);
        // the first generation keeps its original armed timers
        assert_eq!(stale.generations[0].remove_at, Some(remove_time));
        assert_eq!(stale.generations[0].checks.len(), 3);
        // no other checks have been added as stale as no further checks were constructed between
        // nomination and restart.
        state
            .local
            .checklist_set
            .remove_checks(state.local.checklist_id, remove, now);

        // Re-gathering continues and the second generation arrives and completes
        state.set_remote_credentials(remote_credentials);
        let local_credentials = state.local_list().local_credentials().clone();
        state.local.peer.local_credentials = Some(local_credentials.clone());
        state.remote.remote_credentials = Some(local_credentials);

        state.remote.candidate.address.set_port(43);
        state.remote.candidate.base_address.set_port(43);
        let remote_candidate = state.remote.candidate.clone();
        state
            .local_list()
            .add_remote_candidate(remote_candidate.clone());
        state.local.peer.candidate.address.set_port(60);
        state.local.peer.candidate.base_address.set_port(60);
        let local_candidate2 = state.local.peer.candidate.clone();
        state
            .local_list()
            .add_local_candidate(local_candidate2.clone());
        let new_pair2 = CandidatePair::new(local_candidate2, remote_candidate);

        let now = wait_advance(&mut state.local.checklist_set, now);

        let check = state
            .local_list()
            .pairs
            .matching_check(&new_pair2, Nominate::False)
            .unwrap();
        assert_eq!(check.state(), CandidatePairState::Frozen);
        let check_id = check.conncheck_id;

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connecting),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        send_next_check_and_response(&state.local.peer, &state.remote)
            .perform(&mut state.local.checklist_set, now);
        let check = state.local_list().pairs.check_by_id(check_id).unwrap();
        assert_eq!(check.state(), CandidatePairState::Succeeded);

        let CheckListSetPollRet::Event {
            checklist_id: _,
            event: ConnCheckEvent::ComponentState(_cid, ComponentConnectionState::Connected),
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };

        let now = wait_advance(&mut state.local.checklist_set, now);
        state.check_nomination(&new_pair2, now);

        // the second generation's timer has started
        let gen2_grace_deadline = now + SOCKET_GRACE_PERIOD;
        let stale = &state.local_list().stale_generation;
        // gen1: 2 candidates, gen2: 1 candidate (no checks) + 1 candidate (nominated check)
        assert_eq!(stale.generations.len(), 2);
        assert_eq!(stale.generations[0].remove_at, Some(remove_time));
        assert_eq!(stale.generations[1].remove_at, Some(gen2_grace_deadline));

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::WaitUntil(_)
        ));

        // when the first generation's grace period elapses, its sockets are freed
        let now = remove_time;
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local1_addr);
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local2.candidate.base_address);

        // the second generation's timer is still running and the first has been removed
        let stale = &state.local_list().stale_generation;
        assert_eq!(stale.generations.len(), 1);
        assert!(
            stale
                .generations
                .iter()
                .all(|s| s.remove_at == Some(gen2_grace_deadline))
        );

        // when the second generation's grace period elapses, its nominated pair's socket is
        // freed
        let now = gen2_grace_deadline;
        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, local_candidate.base_address);
        assert!(state.local_list().stale_generation.generations.is_empty());

        state.local.checklist_set.close(now);

        let CheckListSetPollRet::RemoveSocket {
            checklist_id: _,
            component_id: 1,
            transport: TransportType::Udp,
            local_addr,
            remote_addr: _,
        } = state.local.checklist_set.poll(now)
        else {
            unreachable!();
        };
        assert_eq!(local_addr, state.local.peer.candidate.base_address);

        assert!(matches!(
            state.local.checklist_set.poll(now),
            CheckListSetPollRet::Closed
        ));
    }
}
