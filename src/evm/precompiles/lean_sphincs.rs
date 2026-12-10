//! Fixed-width leanSPHINCS verification helper on opted-in Parlia networks.
use alloy_evm::precompiles::{DynPrecompile, PrecompileInput};
use alloy_primitives::{address, keccak256, Address, U256};
use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, PUB_KEY_SIZE, SIG_SIZE};
use revm::precompile::{PrecompileHalt, PrecompileId, PrecompileOutput, PrecompileResult};

pub(crate) const ADDRESS: Address = address!("0000000000000000000000000000000000010001");
const COST: u64 = 13_200;
const MESSAGE_SIZE: usize = 32;

fn verify(input: &[u8]) -> bool {
    let Some((key, rest)) = input.split_first_chunk::<PUB_KEY_SIZE>() else { return false };
    let Some((message, signature)) = rest.split_first_chunk::<MESSAGE_SIZE>() else { return false };
    let Ok(signature) = <&[u8; SIG_SIZE]>::try_from(signature) else { return false };

    lean_sphincs::verify(
        &LeanSphincsPublicKey::from_bytes(key),
        message,
        &LeanSphincsSignature::from_bytes(signature),
    )
}

fn run(input: &[u8], gas: u64, reservoir: u64) -> PrecompileResult {
    if gas < COST {
        return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
    }
    let word = U256::from(u8::from(verify(input))).to_be_bytes::<32>();
    Ok(PrecompileOutput::new(COST, word.to_vec().into(), reservoir))
}

pub(crate) fn precompile() -> (Address, DynPrecompile) {
    let id = PrecompileId::custom("LEANSPHINCS_VERIFY");
    (
        ADDRESS,
        DynPrecompile::new(id, |input: PrecompileInput<'_>| {
            run(input.data, input.gas, input.reservoir)
        }),
    )
}

#[path = "lean_sphincs_v2.rs"]
mod lean_sphincs_v2;

pub(crate) const ADDRESS_V2: Address = address!("0000000000000000000000000000000000010003");

pub(crate) fn precompile_v2() -> (Address, DynPrecompile) {
    const GAS: u64 = 24_000;
    let id = PrecompileId::custom("ALT_LEANSPHINCS_V2_VERIFY");
    (ADDRESS_V2, DynPrecompile::new(id, |input: PrecompileInput<'_>| {
        if input.gas < GAS {
            return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, input.reservoir));
        }
        let word = U256::from(u8::from(lean_sphincs_v2::verify_wire(input.data))).to_be_bytes::<32>();
        Ok(PrecompileOutput::new(GAS, word.to_vec().into(), input.reservoir))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::precompile::PrecompileStatus;
    const VALID: &[u8] = include_bytes!("../../../tests/fixtures/lean-sphincs-known-answer.bin");

    #[test]
    fn altlayer_lean_sphincs_fixed_cost_and_invalid_inputs() {
        for (input, expected) in [(VALID, 1u8), (&VALID[..VALID.len() - 1], 0), (&[][..], 0)] {
            let out = run(input, COST, 0).unwrap();
            assert!(out.status.is_success());
            assert_eq!(out.gas_used, COST);
            assert_eq!(out.bytes.as_ref(), U256::from(expected).to_be_bytes::<32>());
            assert_eq!(
                run(input, COST - 1, 0).unwrap().status,
                PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
            );
        }
        let mut wrong = VALID.to_vec();
        wrong[32] ^= 1;
        assert!(!verify(&wrong));
        let mut trailing = VALID.to_vec();
        trailing.push(0);
        assert!(!verify(&trailing));
    }
}
