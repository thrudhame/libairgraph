//! M1 stranger-contact postage.

use crate::CryptoError;
use crate::digest::has_leading_zero_bits;
use airgraph_wire::v0::{
    POW_INNER_ITERATIONS, POW_INNER_LANES, POW_INNER_LEADING_BITS, POW_INNER_MEMORY_KIB,
    POW_INNER_WIDTH,
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

/// `binding` is the canonical context. `start` is freshly drawn by the
/// author; subsequent attempts increment it in the same 64-bit nonce space.
pub fn solve_pow_inner(binding: &[u8], start: u64) -> Result<[u8; POW_INNER_WIDTH], CryptoError> {
    let mut puzzle = Puzzle::new()?;
    let mut nonce = start;
    loop {
        let proof = nonce.to_be_bytes();
        if puzzle.meets_floor(binding, &proof)? {
            return Ok(proof);
        }
        nonce = nonce.wrapping_add(1);
        if nonce == start {
            return Err(CryptoError::Postage);
        }
    }
}

pub fn verify_pow_inner(binding: &[u8], proof: &[u8; POW_INNER_WIDTH]) -> Result<(), CryptoError> {
    if Puzzle::new()?.meets_floor(binding, proof)? {
        Ok(())
    } else {
        Err(CryptoError::Postage)
    }
}

struct Puzzle {
    argon: Argon2<'static>,
    memory: Zeroizing<Vec<Block>>,
}

impl Puzzle {
    fn new() -> Result<Self, CryptoError> {
        let params = Params::new(
            POW_INNER_MEMORY_KIB,
            POW_INNER_ITERATIONS,
            POW_INNER_LANES,
            Some(32),
        )
        .map_err(|_| CryptoError::Derivation)?;
        let memory = Zeroizing::new(vec![Block::new(); params.block_count()]);
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        Ok(Self { argon, memory })
    }

    fn meets_floor(
        &mut self,
        binding: &[u8],
        proof: &[u8; POW_INNER_WIDTH],
    ) -> Result<bool, CryptoError> {
        let mut digest = Zeroizing::new([0; 32]);
        self.argon
            .hash_password_into_with_memory(
                binding,
                proof,
                digest.as_mut(),
                self.memory.as_mut_slice(),
            )
            .map_err(|_| CryptoError::Derivation)?;
        Ok(has_leading_zero_bits(&digest, POW_INNER_LEADING_BITS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solved_proof_verifies_and_binds_the_context() {
        let binding = b"fixed first-contact test context";
        let proof = solve_pow_inner(binding, 0).unwrap();
        // libargon2 reference: first qualifying digest is
        // 0040ce77cc632d7de53c108eebcd76a3a66b7c4e734aaf68683a2bd55b44c76f.
        assert_eq!(proof, 0x0202u64.to_be_bytes());
        verify_pow_inner(binding, &proof).unwrap();
        let mut rejected = 0;
        for other in [b'a', b'b', b'c', b'd'] {
            let mut changed = binding.to_vec();
            changed.push(other);
            if verify_pow_inner(&changed, &proof) == Err(CryptoError::Postage) {
                rejected += 1;
            }
        }
        assert_eq!(rejected, 4);
    }
}
