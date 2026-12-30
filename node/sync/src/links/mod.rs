// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkOS library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The node's side of links over `snarkos-node-transport`.
//! Nothing in this module is built into a node unless its build advertises links (see
//! [`advertises_links`]). Such a node says in its handshakes that it accepts links: by its message
//! version on a router, by the key `links` on a gateway. It opens a link only to a connected peer
//! that said the same, and takes one only from such a peer.

mod admission;
mod blocks_handler;
mod fetch;
mod identity;
mod moved;
mod options;
mod peering;
pub mod route;
mod sink;

pub use fetch::{FetchHooks, NO_BLOCK_WAIT};
pub use identity::AccountIdentity;
pub use moved::{NEW_PEER_GRACE, SYNCING_WINDOW, is_within_new_peer_grace};
pub use options::{LinkOptions, advertises_links};
pub use peering::{
    BlockRead,
    BlockReadHook,
    LinkCounts,
    ListenerLinks,
    NoRoutes,
    ServingHook,
    ServingReport,
    WeakListenerLinks,
};

use std::time::Duration;

/// How long after a peer connected its link is still expected to come up, where this node opens
/// the link: it dialed the connection, and it dials links.
pub(crate) const LINK_WAIT: Duration = Duration::from_secs(5);
