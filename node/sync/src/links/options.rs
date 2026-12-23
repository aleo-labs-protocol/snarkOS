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

//! What a node does with its links.

use snarkos_node_router::messages::Message;
use snarkvm::prelude::Network;

/// Whether a node that sends `message_version` in its handshakes has links: it then builds them
/// for each of its listeners and takes the links of its connected peers, whatever its options.
///
/// A node that sends an older version builds no links and registers nothing with its listeners,
/// and its options do nothing.
pub fn advertises_links<N: Network>(message_version: u32) -> bool {
    message_version >= Message::<N>::LINK_MESSAGE_VERSION
}

/// What a node that has links does beyond taking the links of its peers and serving blocks over
/// its links.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkOptions {
    dial: bool,
    fetch_blocks: bool,
}

impl LinkOptions {
    /// The options of a node that opens a link to each peer it dialed that accepts one, if `dial`,
    /// and whose block sync fetches over links, if `fetch_blocks`.
    pub const fn new(dial: bool, fetch_blocks: bool) -> Self {
        Self { dial, fetch_blocks }
    }

    /// Whether the node opens the link of a connection that it dialed.
    pub const fn dial(&self) -> bool {
        self.dial
    }

    /// Whether block sync fetches blocks over the links.
    pub const fn fetch_blocks(&self) -> bool {
        self.fetch_blocks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    #[test]
    fn a_node_below_the_link_version_has_no_links() {
        let link_version = Message::<CurrentNetwork>::LINK_MESSAGE_VERSION;
        assert!(!advertises_links::<CurrentNetwork>(link_version - 1));
        assert!(advertises_links::<CurrentNetwork>(link_version));
        assert!(advertises_links::<CurrentNetwork>(link_version + 1));
    }
}
