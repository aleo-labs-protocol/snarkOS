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

mod blocks_handler;
mod fetch;
pub mod route;
mod sink;

pub use fetch::{FetchHooks, NO_BLOCK_WAIT};

use std::time::Duration;

/// How long after a peer connected its link is still expected to come up, where this node opens
/// the link: it dialed the connection, and it dials links.
pub(crate) const LINK_WAIT: Duration = Duration::from_secs(5);
