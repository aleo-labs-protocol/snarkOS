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

use super::*;

/// An endorsement of a batch: the signer's address and its signature on the batch ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchSignature<N: Network> {
    pub batch_id: Field<N>,
    pub signer: Address<N>,
    pub signature: ValidatorSignature,
}

impl<N: Network> BatchSignature<N> {
    /// Initializes a new batch signature event.
    pub fn new(batch_id: Field<N>, signer: Address<N>, signature: ValidatorSignature) -> Self {
        Self { batch_id, signer, signature }
    }
}

impl<N: Network> EventTrait for BatchSignature<N> {
    /// Returns the event name.
    #[inline]
    fn name(&self) -> Cow<'static, str> {
        "BatchSignature".into()
    }
}

impl<N: Network> ToBytes for BatchSignature<N> {
    fn write_le<W: Write>(&self, mut writer: W) -> IoResult<()> {
        self.batch_id.write_le(&mut writer)?;
        self.signer.write_le(&mut writer)?;
        self.signature.write_le(&mut writer)?;
        Ok(())
    }
}

impl<N: Network> FromBytes for BatchSignature<N> {
    fn read_le<R: Read>(mut reader: R) -> IoResult<Self> {
        let batch_id = Field::read_le(&mut reader)?;
        // The signer's address resolves through the validator key registry, which decodes no curve point.
        let signer = ValidatorKeyRegistry::<N>::global().read_address(&mut reader, false)?;
        let signature = ValidatorSignature::read_le(&mut reader)?;

        Ok(Self { batch_id, signer, signature })
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod prop_tests {
    #![cfg_attr(not(test), allow(unused_imports))]
    use crate::{BatchSignature, certificate_request::prop_tests::any_field};
    use snarkvm::{
        console::{
            account::{Address, PrivateKey},
            prelude::{FromBytes, ToBytes},
        },
        ledger::narwhal::ValidatorSigningKey,
        utilities::TestRng,
    };

    use bytes::{Buf, BufMut, BytesMut};
    use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
    use test_strategy::proptest;

    type CurrentNetwork = snarkvm::prelude::MainnetV0;

    pub fn any_batch_signature() -> BoxedStrategy<BatchSignature<CurrentNetwork>> {
        (any_field(), any::<u64>())
            .prop_flat_map(|(batch_id, seed)| {
                let rng = &mut TestRng::fixed(seed);
                let private_key = PrivateKey::<CurrentNetwork>::new(rng).unwrap();
                let signer = Address::try_from(&private_key).unwrap();
                let signature =
                    ValidatorSigningKey::from_private_key(&private_key).unwrap().sign_batch_id(batch_id, rng).unwrap();
                Just(BatchSignature::new(batch_id, signer, signature))
            })
            .boxed()
    }

    #[proptest]
    fn serialize_deserialize(#[strategy(any_batch_signature())] original: BatchSignature<CurrentNetwork>) {
        let mut buf = BytesMut::default().writer();
        BatchSignature::write_le(&original, &mut buf).unwrap();

        let deserialized: BatchSignature<CurrentNetwork> = BatchSignature::read_le(buf.into_inner().reader()).unwrap();
        assert_eq!(original, deserialized);
    }
}
