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

#![deny(missing_docs)]
#![deny(unsafe_code)]

//! Authenticated connections between snarkOS nodes.

mod budget;
pub use budget::Budget;

mod conn;
pub use conn::{Config, EndReason, Frames, StartError};
pub(crate) use conn::{Requester, Server, start_requester};

mod hello;
pub use hello::Role;

mod identity;
pub use identity::{Admission, Identity};

mod items;
pub use items::ITEM_LENGTH_BYTES;

mod link;
pub use link::{Gauges, LinkConfig, LinkEnd, LinkEvent, Links, Observer, SetupFailure, TurnedAway};

mod request;
pub use request::Response;

mod route;
pub use route::{Class, Pace, Refusal, RequestError, Route};

mod rt;

mod serve;
#[cfg(test)]
pub(crate) use serve::start_server;
pub use serve::{
    FramesReceived,
    Handler,
    ItemSender,
    LinkStats,
    MostInService,
    Peer,
    Place,
    Refusals,
    Reply,
    ReplyEnded,
    ServingCounts,
};

mod setup;
pub use setup::SetupError;
pub(crate) use setup::{Established, Setup};

mod sockets;

mod tls;
pub(crate) use tls::TlsConfigs;

#[cfg(test)]
pub(crate) mod test_helpers;
