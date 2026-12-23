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
// The layers that follow use these items.
#![allow(dead_code, unused_imports)]

//! Authenticated connections between snarkOS nodes.

mod hello;
pub use hello::Role;

mod identity;
pub use identity::{Admission, Identity};

mod rt;

mod setup;
pub use setup::SetupError;
pub(crate) use setup::{Established, Setup};

mod tls;
pub(crate) use tls::TlsConfigs;

#[cfg(test)]
pub(crate) mod test_helpers;
