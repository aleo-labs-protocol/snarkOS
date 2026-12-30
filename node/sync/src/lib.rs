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

#![forbid(unsafe_code)]

#[macro_use]
extern crate tracing;

#[cfg(feature = "metrics")]
extern crate snarkos_node_metrics as metrics;

pub use snarkos_node_sync_communication_service as communication_service;
pub use snarkos_node_sync_locators as locators;

mod ping;
pub use ping::Ping;

// The commits that follow use these items.
#[allow(dead_code)]
mod block_sync;
pub use block_sync::*;

mod helpers;
pub use helpers::*;

// The commits that follow use these items.
#[allow(dead_code)]
pub mod links;

mod serving;
pub use serving::{BlockRequestOutcome, serve_block_request};
