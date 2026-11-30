// Copyright (C) 2025 Matthew Waters <matthew@centricular.com>
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A [`Stream`] in an ICE [`Agent`](crate::agent::Agent).

use sans_io_time::Instant;

use crate::{
    candidate::{Candidate, TransportType},
    mut_override,
};

/// An ICE [`Stream`]
#[derive(Debug)]
pub struct Stream {
    ffi: *mut crate::ffi::RiceStream,
}

unsafe impl Send for Stream {}
unsafe impl Sync for Stream {}

impl Clone for Stream {
    fn clone(&self) -> Self {
        Self {
            ffi: unsafe { crate::ffi::rice_stream_ref(self.ffi) },
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        unsafe { crate::ffi::rice_stream_unref(self.ffi) };
    }
}

impl Stream {
    pub(crate) fn from_c_full(stream: *mut crate::ffi::RiceStream) -> Self {
        Self { ffi: stream }
    }

    /// An agent-global unique identifier for the ICE stream.
    pub fn id(&self) -> usize {
        unsafe { crate::ffi::rice_stream_get_id(self.ffi) }
    }

    /// The [`Agent`](crate::agent::Agent) that handles this [`Stream`].
    pub fn agent(&self) -> crate::agent::Agent {
        unsafe { crate::agent::Agent::from_c_full(crate::ffi::rice_stream_get_agent(self.ffi)) }
    }

    /// Add a `Component` to this stream.
    pub fn add_component(&self) -> crate::component::Component {
        unsafe {
            crate::component::Component::from_c_full(
                crate::ffi::rice_stream_add_component(self.ffi),
                self.id(),
            )
        }
    }

    /// Retrieve a `Component` from this stream.  If the index doesn't exist or a component is not
    /// available at that index, `None` is returned
    pub fn component(&self, id: usize) -> Option<crate::component::Component> {
        let ret = unsafe { crate::ffi::rice_stream_get_component(self.ffi, id) };
        if ret.is_null() {
            None
        } else {
            Some(crate::component::Component::from_c_full(ret, self.id()))
        }
    }

    /// Retreive the previouly set local ICE credentials for this `Stream`.
    pub fn local_credentials(&self) -> Option<Credentials> {
        let ret = unsafe { crate::ffi::rice_stream_get_local_credentials(self.ffi) };
        if ret.is_null() {
            None
        } else {
            Some(Credentials::from_c_full(ret))
        }
    }

    /// Retreive the previouly set remote ICE credentials for this `Stream`.
    pub fn remote_credentials(&self) -> Option<Credentials> {
        let ret = unsafe { crate::ffi::rice_stream_get_remote_credentials(self.ffi) };
        if ret.is_null() {
            None
        } else {
            Some(Credentials::from_c_full(ret))
        }
    }

    /// Set local ICE credentials for this `Stream`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rice_c::agent::Agent;
    /// # use rice_c::stream::Credentials;
    /// let mut agent = Agent::default();
    /// let stream = agent.add_stream();
    /// let credentials = Credentials::new("user", "pass");
    /// stream.set_local_credentials(&credentials);
    /// assert_eq!(stream.local_credentials(), Some(credentials));
    /// ```
    pub fn set_local_credentials(&self, credentials: &Credentials) {
        unsafe {
            crate::ffi::rice_stream_set_local_credentials(self.ffi, credentials.into_c_none())
        }
    }

    /// Set remote ICE credentials for this `Stream`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rice_c::agent::Agent;
    /// # use rice_c::stream::Credentials;
    /// let agent = Agent::default();
    /// let stream = agent.add_stream();
    /// let credentials = Credentials::new("user", "pass");
    /// stream.set_remote_credentials(&credentials);
    /// assert_eq!(stream.remote_credentials(), Some(credentials));
    /// ```
    pub fn set_remote_credentials(&self, credentials: &Credentials) {
        unsafe {
            crate::ffi::rice_stream_set_remote_credentials(self.ffi, credentials.into_c_none())
        }
    }

    /// Signal the end of local candidates.  Calling this function may allow ICE processing to
    /// complete.
    pub fn end_of_local_candidates(&self) {
        unsafe { crate::ffi::rice_stream_end_of_local_candidates(self.ffi) }
    }

    /// Retrieve previously set local candidates for connection checks from this stream.
    pub fn local_candidates(&self) -> Vec<Candidate> {
        unsafe {
            let mut len = 0;
            crate::ffi::rice_stream_get_local_candidates(self.ffi, &mut len, core::ptr::null_mut());
            let mut ret = vec![crate::ffi::RiceCandidate::zeroed(); len];
            crate::ffi::rice_stream_get_local_candidates(self.ffi, &mut len, ret.as_mut_ptr());
            ret.into_iter().map(Candidate::from_c_full).collect()
        }
    }

    /// Add a remote candidate for connection checks for use with this stream
    pub fn add_remote_candidate(&self, cand: &impl crate::candidate::CandidateApi) {
        unsafe { crate::ffi::rice_stream_add_remote_candidate(self.ffi, cand.as_c()) }
    }

    /// Indicate that no more candidates are expected from the peer.  This may allow the ICE
    /// process to complete.
    pub fn end_of_remote_candidates(&self) {
        unsafe { crate::ffi::rice_stream_end_of_remote_candidates(self.ffi) }
    }

    /// Retrieve previously set remote candidates for connection checks from this stream.
    pub fn remote_candidates(&self) -> Vec<Candidate> {
        unsafe {
            let mut len = 0;
            crate::ffi::rice_stream_get_remote_candidates(
                self.ffi,
                &mut len,
                core::ptr::null_mut(),
            );
            let mut ret = vec![crate::ffi::RiceCandidate::zeroed(); len];
            crate::ffi::rice_stream_get_remote_candidates(self.ffi, &mut len, ret.as_mut_ptr());
            ret.into_iter().map(Candidate::from_c_full).collect()
        }
    }

    /// Add a local candidate for this stream.
    ///
    /// Returns whether the candidate was added internally.
    pub fn add_local_candidate(&self, candidate: &impl crate::candidate::CandidateApi) -> bool {
        unsafe { crate::ffi::rice_stream_add_local_candidate(self.ffi, candidate.as_c()) }
    }

    /// Add a local candidate for this stream.
    ///
    /// Returns whether the candidate was added internally.
    pub fn add_local_gathered_candidate(&self, gathered: GatheredCandidate) -> bool {
        unsafe { crate::ffi::rice_stream_add_local_gathered_candidate(self.ffi, &gathered.ffi) }
    }

    /// Provide a reply to the
    /// [`AgentPoll::AllocateSocket`](crate::agent::AgentPoll::AllocateSocket) request.  The
    /// `component_id`, `transport`, `from`, and `to` values must match exactly with the request.
    pub fn allocated_socket(
        &self,
        component_id: usize,
        transport: TransportType,
        from: &crate::Address,
        to: &crate::Address,
        socket_addr: Option<crate::Address>,
        now: Instant,
    ) {
        let socket_addr = if let Some(addr) = socket_addr {
            addr.into_c_full()
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            crate::ffi::rice_stream_handle_allocated_socket(
                self.ffi,
                component_id,
                transport.into(),
                from.as_c(),
                to.as_c(),
                socket_addr,
                now.as_nanos(),
            )
        }
    }

    /// The list of component ids available in this stream
    pub fn component_ids(&self) -> Vec<usize> {
        unsafe {
            let mut len = 0;
            crate::ffi::rice_stream_component_ids(self.ffi, &mut len, core::ptr::null_mut());
            let mut ret = vec![0; len];
            crate::ffi::rice_stream_component_ids(self.ffi, &mut len, ret.as_mut_ptr());
            ret.resize(len.min(ret.len()), 0);
            ret
        }
    }

    /// Provide the stream with data that has been received on an external socket.  The returned
    /// value indicates what has been done with the data and any application data that has been
    /// received.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_incoming_data<'a>(
        &self,
        component_id: usize,
        transport: TransportType,
        from: crate::Address,
        to: crate::Address,
        data: &'a [u8],
        now: Instant,
        ignorable: Option<&mut RecvIgnorable>,
    ) -> StreamIncomingDataReply<'a> {
        unsafe {
            let mut stream_ret = crate::ffi::RiceStreamIncomingData::default();
            let ignorable = if let Some(ignorable) = ignorable {
                ignorable.ffi
            } else {
                core::ptr::null_mut()
            };
            crate::ffi::rice_stream_handle_incoming_data(
                self.ffi,
                component_id,
                transport.into(),
                from.as_c(),
                to.as_c(),
                data.as_ptr(),
                data.len(),
                now.as_nanos(),
                &mut stream_ret,
                ignorable,
            );
            StreamIncomingDataReply {
                handled: stream_ret.handled,
                have_more_data: stream_ret.have_more_data,
                data: stream_ret.data,
                _phantom: Default::default(),
            }
        }
    }

    /// Send an ignorable error.
    ///
    /// Send an error produced by [`Stream::handle_incoming_data`] that could have been (but was not)
    /// handled by another agent listening on the same local port.
    ///
    /// This should be called once all agents listening on the same local socket port have failed
    /// to handle the incoming data.
    pub fn send_ignorable_error(&mut self, ignorable: RecvIgnorable) {
        unsafe {
            crate::ffi::rice_stream_send_ignorable_error(self.ffi, ignorable.ffi);
        }
    }

    /// Poll for any received data.
    ///
    /// Must be called after `handle_incoming_data` if `have_more_data` is `true`.
    pub fn poll_recv(&self) -> Option<PollRecv> {
        unsafe {
            let mut len = 0;
            let mut component_id = 0;
            let ptr = crate::ffi::rice_stream_poll_recv(self.ffi, &mut component_id, &mut len);
            if ptr.is_null() || len == 0 {
                return None;
            }
            Some(PollRecv {
                component_id,
                data: RecvData {
                    data: crate::ffi::RiceDataImpl {
                        ptr,
                        size: len,
                        offset: 0,
                    },
                },
            })
        }
    }

    /// Perform an ICE restart of this stream.
    pub fn restart(&self, config: &RestartStreamConfig, now: Instant) {
        unsafe {
            crate::ffi::rice_stream_restart(self.ffi, config.ffi, now.as_nanos());
        }
    }
}

/// Data that should be sent to a peer as a result of calling [`Stream::poll_recv()`].
#[derive(Debug)]
pub struct PollRecv {
    /// The component id that the data was received for.
    pub component_id: usize,
    /// The received data.
    pub data: RecvData,
}

/// Data to send.
#[derive(Debug)]
pub struct RecvData {
    data: crate::ffi::RiceDataImpl,
}

/// SAFETY: data pointer is never modified.
unsafe impl Send for RecvData {}

impl core::ops::Deref for RecvData {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        unsafe {
            let data = core::slice::from_raw_parts(self.data.ptr, self.data.size);
            &data[self.data.offset..]
        }
    }
}

impl Drop for RecvData {
    fn drop(&mut self) {
        unsafe { crate::ffi::rice_free_data(mut_override(self.data.ptr), self.data.size) }
    }
}

/// Return value to [`Stream::handle_incoming_data`].
#[derive(Debug)]
pub struct StreamIncomingDataReply<'a> {
    /// Some of the data was handled
    pub handled: bool,
    /// Data was received in addition to any in the `data` field that could be retrieved with
    /// [`Stream::poll_recv`].
    pub have_more_data: bool,
    data: crate::ffi::RiceData,
    _phantom: core::marker::PhantomData<&'a [u8]>,
}

impl StreamIncomingDataReply<'_> {
    /// Any application data that could be parsed from the incoming data.
    pub fn data(&self) -> Option<&[u8]> {
        unsafe { self.data.data() }
    }
}

/// An error reply that can be ignored if another agent handles the STUN message.
///
/// Typically encountered when multiple agents are running using the same local socket in an
/// ICE-lite configuration.
#[derive(Debug)]
pub struct RecvIgnorable {
    ffi: *mut crate::ffi::RiceRecvIgnorable,
}

impl Drop for RecvIgnorable {
    fn drop(&mut self) {
        unsafe {
            crate::ffi::rice_recv_ignorable_free(self.ffi);
        }
    }
}

impl Default for RecvIgnorable {
    fn default() -> Self {
        Self::new()
    }
}

impl RecvIgnorable {
    /// Construct a new [`RecvIgnorable`].
    pub fn new() -> Self {
        unsafe {
            Self {
                ffi: crate::ffi::rice_recv_ignorable_new(),
            }
        }
    }

    /// Whether an ignorable receive error has been filled.
    pub fn has_contents(&self) -> bool {
        unsafe { crate::ffi::rice_recv_ignorable_has_contents(self.ffi) }
    }
}

/// A set of ICE/TURN credentials.
#[derive(Debug)]
pub struct Credentials {
    ffi: *mut crate::ffi::RiceCredentials,
}

impl Credentials {
    /// Create a new set of ICE/TURN credentials with the provided username and password.
    pub fn new(ufrag: &str, passwd: &str) -> Self {
        let ufrag = std::ffi::CString::new(ufrag).unwrap();
        let passwd = std::ffi::CString::new(passwd).unwrap();
        unsafe {
            Self {
                ffi: crate::ffi::rice_credentials_new(ufrag.as_ptr(), passwd.as_ptr()),
            }
        }
    }

    /// The username for this credential.
    pub fn user(&self) -> String {
        unsafe {
            let user = crate::ffi::rice_credentials_get_user(self.ffi);
            let owned = std::ffi::CStr::from_ptr(user).to_str().unwrap().to_string();
            crate::ffi::rice_string_free(user);
            owned
        }
    }

    /// The password of this credential.
    pub fn password(&self) -> String {
        unsafe {
            let pass = crate::ffi::rice_credentials_get_password(self.ffi);
            let owned = std::ffi::CStr::from_ptr(pass).to_str().unwrap().to_string();
            crate::ffi::rice_string_free(pass);
            owned
        }
    }

    pub(crate) fn from_c_full(ffi: *mut crate::ffi::RiceCredentials) -> Self {
        Self { ffi }
    }

    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn into_c_none(&self) -> *const crate::ffi::RiceCredentials {
        self.ffi
    }
}

impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        unsafe { crate::ffi::rice_credentials_eq(self.ffi, other.ffi) }
    }
}

impl Clone for Credentials {
    fn clone(&self) -> Self {
        Self {
            ffi: unsafe { crate::ffi::rice_credentials_copy(self.ffi) },
        }
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        unsafe { crate::ffi::rice_credentials_free(self.ffi) }
    }
}

/// A locally gathered candidate.
#[derive(Debug)]
pub struct GatheredCandidate {
    pub(crate) ffi: crate::ffi::RiceGatheredCandidate,
}

unsafe impl Send for GatheredCandidate {}

impl GatheredCandidate {
    pub(crate) fn from_c_full(ffi: crate::ffi::RiceGatheredCandidate) -> Self {
        Self { ffi }
    }

    /// Consume the contents of the mutable reference without leaving an invalid invariant.
    ///
    /// This is useful when handling
    /// [`AgentGatheredCandidate`](crate::agent::AgentGatheredCandidate).
    pub fn take(&mut self) -> Self {
        unsafe {
            let mut ffi = crate::ffi::RiceGatheredCandidate {
                candidate: crate::ffi::RiceCandidate::zeroed(),
                turn_agent: core::ptr::null_mut(),
            };
            core::mem::swap(&mut ffi, &mut self.ffi);
            Self { ffi }
        }
    }

    /// The [`Candidate`].
    pub fn candidate(&self) -> crate::candidate::Candidate {
        unsafe { crate::candidate::Candidate::from_c_none(&self.ffi.candidate) }
    }
}

impl Drop for GatheredCandidate {
    fn drop(&mut self) {
        unsafe {
            let mut ffi = crate::ffi::RiceGatheredCandidate {
                candidate: crate::ffi::RiceCandidate::zeroed(),
                turn_agent: core::ptr::null_mut(),
            };
            core::mem::swap(&mut ffi, &mut self.ffi);
            let mut ret = crate::ffi::RiceAgentPoll {
                tag: crate::ffi::RICE_AGENT_POLL_GATHERED_CANDIDATE,
                field1: crate::ffi::RiceAgentPoll__bindgen_ty_1 {
                    field6: core::mem::ManuallyDrop::new(
                        crate::ffi::RiceAgentPoll__bindgen_ty_1__bindgen_ty_6 {
                            gathered_candidate: crate::ffi::RiceAgentGatheredCandidate {
                                stream_id: 0,
                                gathered: ffi,
                            },
                        },
                    ),
                },
            };
            crate::ffi::rice_agent_poll_clear(&raw mut ret);
        }
    }
}

/// Configuration for what to reset when restarting.
#[derive(Debug)]
pub struct RestartStreamConfig {
    ffi: *mut crate::ffi::RiceStreamRestartConfig,
}

impl Default for RestartStreamConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl RestartStreamConfig {
    /// Construct a new [`RestartStreamConfig`] for initiating a restart of a stream.
    pub fn new() -> Self {
        unsafe {
            Self {
                ffi: crate::ffi::rice_stream_restart_config_new(),
            }
        }
    }

    /// Configure the local credentials to use after the ICE-restart.
    pub fn set_new_local_credentials(self, credentials: &Credentials) -> Self {
        unsafe {
            crate::ffi::rice_stream_restart_config_set_new_local_credentials(
                self.ffi,
                credentials.ffi,
            );
        }
        self
    }

    /// Configure the local credentials to use after the ICE-restart.
    pub fn new_local_credentials(&self) -> Option<Credentials> {
        unsafe {
            let ret = crate::ffi::rice_stream_restart_config_get_new_local_credentials(self.ffi);
            if ret.is_null() {
                None
            } else {
                Some(Credentials::from_c_full(ret))
            }
        }
    }

    /// Configure whether any existing local candidates are removed or kept.
    pub fn set_remove_local_candidates(self, remove: bool) -> Self {
        unsafe {
            crate::ffi::rice_stream_restart_config_set_remove_local_candidates(self.ffi, remove);
        }
        self
    }

    /// Retrieve whether any existing local candidates are removed or kept.
    pub fn remove_local_candidates(&self) -> bool {
        unsafe { crate::ffi::rice_stream_restart_config_get_remove_local_candidates(self.ffi) }
    }
}

impl Clone for RestartStreamConfig {
    fn clone(&self) -> Self {
        unsafe {
            Self {
                ffi: crate::ffi::rice_stream_restart_config_copy(self.ffi),
            }
        }
    }
}

impl Drop for RestartStreamConfig {
    fn drop(&mut self) {
        unsafe {
            crate::ffi::rice_stream_restart_config_free(self.ffi);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use core::net::SocketAddr;

    use crate::{
        agent::{Agent, AgentPoll},
        candidate::CandidateApi,
        component::ComponentConnectionState,
    };
    use rice_stun_types::attribute::{IceControlled, IceControlling, Priority, UseCandidate};
    use stun_proto::agent::{StunAgent, StunError};
    use stun_proto::auth::ShortTermAuth;
    use stun_proto::types::attribute::*;
    use stun_proto::types::message::{
        BINDING, IntegrityAlgorithm, Message, MessageClass, MessageIntegrityCredentials,
        MessageWrite, MessageWriteExt, MessageWriteVec, ShortTermCredentials, ValidateError,
    };

    #[test]
    fn getters() {
        let _log = crate::tests::test_init_log();
        let agent = Agent::builder().build();
        let stream = agent.add_stream();
        let component = stream.add_component();

        assert_eq!(stream.id(), stream.clone().id());
        assert_eq!(agent.id(), stream.agent().id());
        assert_eq!(
            component.id(),
            stream.component(component.id()).unwrap().id()
        );
        assert!(stream.component(0).is_none());
    }

    #[test]
    fn gather_candidates() {
        let _log = crate::tests::test_init_log();
        let addr: crate::Address = "192.168.0.1:1000".parse().unwrap();
        let stun_addr: crate::Address = "102.168.0.200:2000".parse().unwrap();
        let agent = Agent::builder().build();
        let stream = agent.add_stream();
        let component = stream.add_component();
        let transport = TransportType::Tcp;
        let local_credentials = Credentials::new("luser", "lpass");
        let remote_credentials = Credentials::new("ruser", "rpass");

        agent.add_stun_server(transport, stun_addr);
        stream.set_local_credentials(&local_credentials);
        stream.set_remote_credentials(&remote_credentials);
        component
            .gather_candidates([(transport, &addr)], [])
            .unwrap();

        let AgentPoll::AllocateSocket(ref alloc) = agent.poll(Instant::ZERO) else {
            unreachable!()
        };
        let from = &alloc.from;
        let to = &alloc.to;
        let component_id = alloc.component_id;

        let AgentPoll::GatheredCandidate(ref _candidate) = agent.poll(Instant::ZERO) else {
            unreachable!()
        };

        let AgentPoll::GatheredCandidate(ref _candidate) = agent.poll(Instant::ZERO) else {
            unreachable!()
        };

        let AgentPoll::WaitUntilNanos(now) = agent.poll(Instant::ZERO) else {
            unreachable!()
        };

        let tcp_from_addr: crate::Address = "192.168.200.4:3000".parse().unwrap();
        stream.allocated_socket(
            component_id,
            TransportType::Tcp,
            from,
            to,
            Some(tcp_from_addr),
            Instant::from_nanos(now),
        );

        let _ = agent.poll_transmit(Instant::ZERO).unwrap();

        let _ = agent.poll(Instant::ZERO);
        let _ = agent.poll(Instant::ZERO);
    }

    fn remote_generate_check(
        remote_candidate: &Candidate,
        local_credentials: &Credentials,
        remote_credentials: &Credentials,
        nominate: bool,
        controlling: bool,
    ) -> Vec<u8> {
        // send a request from some unknown to the local agent address to produce a peer
        // reflexive candidate on the local agent
        let mut request = Message::builder_request(BINDING, MessageWriteVec::new());
        let priority = Priority::new(remote_candidate.priority());
        request.add_attribute(&priority).unwrap();
        if controlling {
            request.add_attribute(&IceControlling::new(200)).unwrap();
        } else {
            request.add_attribute(&IceControlled::new(200)).unwrap();
        }
        let username =
            Username::new(&(remote_credentials.user() + ":" + &local_credentials.password()))
                .unwrap();
        request.add_attribute(&username).unwrap();
        if nominate {
            request.add_attribute(&UseCandidate::new()).unwrap();
        }
        request
            .add_message_integrity(
                &MessageIntegrityCredentials::ShortTerm(ShortTermCredentials::new(
                    remote_credentials.password(),
                )),
                IntegrityAlgorithm::Sha1,
            )
            .unwrap();
        request.add_fingerprint().unwrap();

        request.finish()
    }

    #[test]
    fn two_component_nomination() {
        let _log = crate::tests::test_init_log();
        for order in [[1, 2], [2, 1]] {
            let agent = Agent::builder().ice_lite(true).controlling(false).build();
            let stream = agent.add_stream();
            let first_component = stream.add_component();
            let second_component = stream.add_component();
            let local_credentials = Credentials::new("luser", "lpass");
            let remote_credentials = Credentials::new("ruser", "rpass");
            stream.set_local_credentials(&local_credentials);
            stream.set_remote_credentials(&remote_credentials);
            let pairs = order.map(|component_id| {
                let local = Candidate::builder(
                    component_id,
                    crate::candidate::CandidateType::Host,
                    TransportType::Udp,
                    "0",
                    SocketAddr::from(([192, 168, 1, 1], 1000 + component_id as u16)).into(),
                )
                .build();
                let remote = Candidate::builder(
                    component_id,
                    crate::candidate::CandidateType::Host,
                    TransportType::Udp,
                    "0",
                    SocketAddr::from(([192, 168, 2, 2], 2000 + component_id as u16)).into(),
                )
                .build();
                stream.add_local_candidate(&local);
                stream.add_remote_candidate(&remote);
                (local, remote)
            });
            stream.end_of_local_candidates();
            stream.end_of_remote_candidates();
            let now = Instant::ZERO;

            for (local, remote) in &pairs {
                let request = remote_generate_check(
                    remote,
                    &remote_credentials,
                    &local_credentials,
                    true,
                    true,
                );
                let reply = stream.handle_incoming_data(
                    local.component_id(),
                    TransportType::Udp,
                    remote.address(),
                    local.base_address(),
                    &request,
                    now,
                    None,
                );
                assert!(reply.handled);
                let transmit = agent.poll_transmit(now).unwrap();
                assert_eq!(transmit.from, local.address());
                assert_eq!(transmit.to, remote.address());
                let response = Message::from_bytes(transmit.data()).unwrap();
                assert!(response.has_class(MessageClass::Success));
                response
                    .validate_integrity(&MessageIntegrityCredentials::ShortTerm(
                        ShortTermCredentials::new(local_credentials.password()),
                    ))
                    .unwrap();
                assert!(agent.poll_transmit(now).is_none());
                if local.component_id() == order[0] {
                    assert!(matches!(agent.poll(now), AgentPoll::WaitUntilNanos(_)));
                    assert!(first_component.selected_pair().is_none());
                    assert!(second_component.selected_pair().is_none());
                }
            }

            for (local, remote) in &pairs {
                let component_id = local.component_id();
                let AgentPoll::SelectedPair(selected) = agent.poll(now) else {
                    unreachable!();
                };
                assert_eq!(selected.stream_id, stream.id());
                assert_eq!(selected.component_id, component_id);
                assert_eq!(&selected.local, local);
                assert_eq!(&selected.remote, remote);
                let AgentPoll::ComponentStateChange(change) = agent.poll(now) else {
                    unreachable!();
                };
                assert_eq!(change.stream_id, stream.id());
                assert_eq!(change.component_id, component_id);
                assert_eq!(change.state, ComponentConnectionState::Completed);
                let component = stream.component(component_id).unwrap();
                assert_eq!(component.state(), ComponentConnectionState::Completed);
                let selected = component.selected_pair().unwrap();
                assert_eq!(&selected.local, local);
                assert_eq!(&selected.remote, remote);
            }
            assert!(matches!(agent.poll(now), AgentPoll::WaitUntilNanos(_)));
        }
    }

    #[test]
    fn ice_lite_ignores_wrong_credentials() {
        let _log = crate::tests::test_init_log();
        let agent = Agent::builder().ice_lite(true).controlling(false).build();
        let mut stream = agent.add_stream();
        let _component = stream.add_component();
        let local_creds = Credentials::new("luser", "lpass");
        let remote_creds = Credentials::new("ruser", "rpass");
        stream.set_local_credentials(&local_creds);
        stream.set_remote_credentials(&remote_creds);

        let local_addr = crate::Address::from("192.168.1.1:1111".parse::<SocketAddr>().unwrap());
        let local_candidate = Candidate::builder(
            1,
            crate::candidate::CandidateType::Host,
            TransportType::Udp,
            "0",
            local_addr.clone(),
        )
        .base_address(local_addr.clone())
        .priority(100)
        .build();
        stream.add_local_candidate(&local_candidate);
        stream.end_of_local_candidates();
        let remote_addr = crate::Address::from("192.168.2.2:2222".parse::<SocketAddr>().unwrap());
        let remote_candidate = Candidate::builder(
            1,
            crate::candidate::CandidateType::Host,
            TransportType::Udp,
            "0",
            remote_addr.clone(),
        )
        .base_address(remote_addr.clone())
        .priority(100)
        .build();
        stream.add_remote_candidate(&remote_candidate);
        stream.end_of_remote_candidates();
        let now = Instant::ZERO;

        let correct_credentials = local_creds.clone();
        let wrong_user = Credentials::new(
            &format!("{}wrong", correct_credentials.user()),
            &correct_credentials.password(),
        );
        let msg = remote_generate_check(&remote_candidate, &local_creds, &wrong_user, true, true);
        let mut ignorable = RecvIgnorable::new();
        let reply = stream.handle_incoming_data(
            1,
            TransportType::Udp,
            remote_candidate.address(),
            local_candidate.base_address(),
            &msg,
            now,
            Some(&mut ignorable),
        );
        assert!(reply.handled);
        assert!(ignorable.has_contents());
        stream.send_ignorable_error(ignorable);

        let Some(transmit) = agent.poll_transmit(now) else {
            unreachable!();
        };
        assert!(agent.poll_transmit(now).is_none());

        assert_eq!(transmit.from, local_candidate.address());
        let response = Message::from_bytes(transmit.data()).unwrap();
        assert!(response.has_class(MessageClass::Error));
        assert!(matches!(
            response.validate_integrity(&MessageIntegrityCredentials::ShortTerm(
                ShortTermCredentials::new(wrong_user.password()),
            )),
            Ok(IntegrityAlgorithm::Sha1)
        ));
        tracing::trace!("received: {response}");

        let wrong_password = Credentials::new(
            &correct_credentials.user(),
            &format!("{}wrong", correct_credentials.password()),
        );
        let msg =
            remote_generate_check(&remote_candidate, &local_creds, &wrong_password, true, true);
        let mut ignorable = RecvIgnorable::new();
        let reply = stream.handle_incoming_data(
            1,
            TransportType::Udp,
            remote_candidate.address(),
            local_candidate.base_address(),
            &msg,
            now,
            Some(&mut ignorable),
        );
        assert!(reply.handled);
        assert!(ignorable.has_contents());
        stream.send_ignorable_error(ignorable);

        let Some(transmit) = agent.poll_transmit(now) else {
            unreachable!();
        };
        assert!(agent.poll_transmit(now).is_none());

        assert_eq!(transmit.from, local_candidate.address());
        let response = Message::from_bytes(transmit.data()).unwrap();
        assert!(response.has_class(MessageClass::Error));
        assert!(matches!(
            response.validate_integrity(&MessageIntegrityCredentials::ShortTerm(
                ShortTermCredentials::new(wrong_password.password()),
            )),
            Err(ValidateError::IntegrityFailed),
        ));
        tracing::trace!("received: {response}");

        let msg = remote_generate_check(
            &remote_candidate,
            &local_creds,
            &correct_credentials,
            true,
            true,
        );
        let mut ignorable = RecvIgnorable::new();
        let reply = stream.handle_incoming_data(
            1,
            TransportType::Udp,
            remote_candidate.address(),
            local_candidate.base_address(),
            &msg,
            now,
            Some(&mut ignorable),
        );
        assert!(reply.handled);
        assert!(!ignorable.has_contents());

        let Some(transmit) = agent.poll_transmit(now) else {
            unreachable!();
        };
        assert!(agent.poll_transmit(now).is_none());

        assert_eq!(transmit.from, local_candidate.address());
        let response = Message::from_bytes(transmit.data()).unwrap();
        assert!(response.has_class(MessageClass::Success));
        assert!(matches!(
            response.validate_integrity(&MessageIntegrityCredentials::ShortTerm(
                ShortTermCredentials::new(correct_credentials.password()),
            )),
            Ok(IntegrityAlgorithm::Sha1)
        ));
        tracing::trace!("received: {response}");

        let AgentPoll::SelectedPair(pair) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(pair.local, local_candidate);
        assert_eq!(pair.remote, remote_candidate);
        let AgentPoll::ComponentStateChange(changes) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(changes.state, ComponentConnectionState::Completed);

        let recv = [8; 9];
        let ret = stream.handle_incoming_data(
            1,
            TransportType::Udp,
            remote_addr,
            local_addr,
            recv.as_slice(),
            now,
            None,
        );
        assert_eq!(ret.data().unwrap(), recv);

        agent.close(now);

        let AgentPoll::RemoveSocket(_removed) = agent.poll(now) else {
            unreachable!();
        };
        let AgentPoll::Closed = agent.poll(now) else {
            unreachable!();
        };
    }

    fn wait_advance(agent: &mut Agent, now: Instant) -> Instant {
        let AgentPoll::WaitUntilNanos(next) = agent.poll(now) else {
            unreachable!();
        };
        let next = Instant::from_nanos(next);
        assert!(next > now);
        next
    }

    fn handle_binding_request(
        local_auth: &ShortTermAuth,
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

        let mut response = if ice_controlling.is_err() && ice_controlled.is_err() {
            tracing::warn!("missing ice controlled/controlling attribute");
            let mut response = Message::builder_error(msg, MessageWriteVec::new());
            let error = ErrorCode::builder(ErrorCode::BAD_REQUEST).build()?;
            response.add_attribute(&error)?;
            response
        } else if let Some(error_code) = error_response {
            tracing::info!("responding with error {}", error_code);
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

    fn transmit_send<T: AsRef<[u8]>>(transport: TransportType, data: T) -> Box<[u8]> {
        match transport {
            TransportType::Udp => data.as_ref().into(),
            TransportType::Tcp => {
                let len = data.as_ref().len();
                let mut ret = Vec::with_capacity(2 + len);
                ret.resize(2, 0);
                ret[0] = ((len & 0xff00) >> 8) as u8;
                ret[1] = (len & 0xff) as u8;
                ret.extend_from_slice(data.as_ref());
                ret.into_boxed_slice()
            }
        }
    }

    fn reply_to_conncheck<T: AsRef<[u8]>>(
        agent: &mut StunAgent,
        auth: &ShortTermAuth,
        transport: TransportType,
        from: SocketAddr,
        data: T,
        error_response: Option<u16>,
        response_address: Option<SocketAddr>,
        now: Instant,
    ) -> Option<Box<[u8]>> {
        let offset = match transport {
            TransportType::Udp => 0,
            TransportType::Tcp => 2,
        };
        tracing::trace!("data: {:x?}", data.as_ref());
        match Message::from_bytes(&data.as_ref()[offset..]) {
            Err(e) => tracing::error!("error parsing STUN message {e:?}"),
            Ok(msg) => {
                tracing::debug!("received {}", msg);
                if msg.has_class(MessageClass::Request) && msg.has_method(BINDING) {
                    let transmit = agent
                        .send(
                            handle_binding_request(
                                auth,
                                &msg,
                                from,
                                error_response,
                                response_address,
                            )
                            .unwrap(),
                            from,
                            now,
                        )
                        .unwrap();
                    return Some(transmit_send(transport, transmit.data));
                }
            }
        }
        None
    }

    #[test]
    fn tcp_active() {
        let _log = crate::tests::test_init_log();
        let mut agent = Agent::builder().controlling(true).build();
        let stream = agent.add_stream();
        let component = stream.add_component();
        let local_creds = Credentials::new("luser", "lpass");
        let remote_creds = Credentials::new("ruser", "rpass");
        stream.set_local_credentials(&local_creds);
        stream.set_remote_credentials(&remote_creds);

        let tcp_local_addr =
            crate::Address::from("192.168.1.1:1111".parse::<SocketAddr>().unwrap());
        let local_addr = crate::Address::from("192.168.1.1:9".parse::<SocketAddr>().unwrap());
        let local_candidate = Candidate::builder(
            1,
            crate::candidate::CandidateType::Host,
            TransportType::Tcp,
            "0",
            local_addr.clone(),
        )
        .base_address(local_addr.clone())
        .tcp_type(crate::candidate::TcpType::Active)
        .priority(100)
        .build();
        stream.add_local_candidate(&local_candidate);
        stream.end_of_local_candidates();
        let remote_addr = crate::Address::from("192.168.2.2:2222".parse::<SocketAddr>().unwrap());
        let remote_candidate = Candidate::builder(
            1,
            crate::candidate::CandidateType::Host,
            TransportType::Tcp,
            "0",
            remote_addr.clone(),
        )
        .base_address(remote_addr.clone())
        .priority(100)
        .tcp_type(crate::candidate::TcpType::Passive)
        .build();
        stream.add_remote_candidate(&remote_candidate);
        stream.end_of_remote_candidates();
        let now = Instant::ZERO;
        let mut remote_auth = ShortTermAuth::new();
        remote_auth.set_credentials(
            ShortTermCredentials::new(remote_creds.password()),
            stun_proto::types::message::IntegrityAlgorithm::Sha1,
        );
        let mut remote_agent = StunAgent::builder(
            stun_proto::types::TransportType::Tcp,
            remote_addr.as_socket(),
        )
        .remote_addr(tcp_local_addr.as_socket())
        .build();

        let AgentPoll::AllocateSocket(allocate) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(allocate.stream_id, stream.id());
        assert_eq!(allocate.component_id, component.id());
        assert_eq!(allocate.transport, TransportType::Tcp);
        assert_eq!(allocate.from, local_candidate.base_address());
        assert_eq!(allocate.to, remote_candidate.base_address());

        let AgentPoll::ComponentStateChange(state_change) = agent.poll(now) else {
            unreachable!()
        };
        assert_eq!(state_change.state, ComponentConnectionState::Connecting);

        stream.allocated_socket(
            allocate.component_id,
            allocate.transport,
            &allocate.from,
            &allocate.to,
            Some(tcp_local_addr.clone()),
            now,
        );
        agent.poll(now);

        let Some(transmit) = agent.poll_transmit(now) else {
            unreachable!();
        };
        assert!(agent.poll_transmit(now).is_none());

        assert_eq!(transmit.from, tcp_local_addr);
        let reply = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            TransportType::Tcp,
            transmit.from.as_socket(),
            transmit.data(),
            None,
            None,
            now,
        )
        .unwrap();

        let reply = stream.handle_incoming_data(
            1,
            TransportType::Tcp,
            remote_candidate.address(),
            tcp_local_addr.clone(),
            &reply,
            now,
            None,
        );
        assert!(reply.handled);

        let AgentPoll::ComponentStateChange(state_change) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(state_change.state, ComponentConnectionState::Connected);

        let data = [5; 17];
        let transmit = component.send(data.as_slice(), now).unwrap();
        assert_eq!(transmit.transport, TransportType::Tcp);
        assert_eq!(transmit.from, tcp_local_addr);
        assert_eq!(transmit.to, remote_candidate.address());

        let now = wait_advance(&mut agent, now);
        agent.poll(now);

        let Some(transmit) = agent.poll_transmit(now) else {
            unreachable!();
        };
        assert!(agent.poll_transmit(now).is_none());
        let reply = reply_to_conncheck(
            &mut remote_agent,
            &remote_auth,
            TransportType::Tcp,
            transmit.from.as_socket(),
            transmit.data(),
            None,
            None,
            now,
        )
        .unwrap();

        let reply = stream.handle_incoming_data(
            1,
            TransportType::Tcp,
            remote_candidate.address(),
            tcp_local_addr.clone(),
            &reply,
            now,
            None,
        );
        assert!(reply.handled);

        let AgentPoll::SelectedPair(selected) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(selected.local.base_address(), tcp_local_addr);
        let AgentPoll::ComponentStateChange(state_change) = agent.poll(now) else {
            unreachable!();
        };
        assert_eq!(state_change.state, ComponentConnectionState::Completed);

        let recv = [0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        for split in [1, 2, 6] {
            let ret = stream.handle_incoming_data(
                1,
                TransportType::Tcp,
                remote_addr.clone(),
                tcp_local_addr.clone(),
                &recv.as_slice()[..split],
                now,
                None,
            );
            tracing::info!(
                "split {split} push {:?} returned {ret:?}",
                &recv.as_slice()[..split]
            );
            assert!(ret.handled);
            assert!(!ret.have_more_data);
            assert!(ret.data().is_none());
            let ret = stream.handle_incoming_data(
                1,
                TransportType::Tcp,
                remote_addr.clone(),
                tcp_local_addr.clone(),
                &recv.as_slice()[split..],
                now,
                None,
            );
            tracing::info!(
                "split {split} push {:?} returned {ret:?}",
                &recv.as_slice()[split..]
            );
            assert!(ret.handled);
            assert!(ret.have_more_data);
            let ret = stream.poll_recv().unwrap();
            assert_eq!(ret.data.as_ref(), &recv[2..]);
        }

        agent.close(now);

        let AgentPoll::RemoveSocket(_removed) = agent.poll(now) else {
            unreachable!();
        };
        let AgentPoll::Closed = agent.poll(now) else {
            unreachable!();
        };
    }
}
