//! UserPromptSubmit guard.
//!
//! Blocks a user prompt that pastes a raw private key or seed phrase into the model
//! context. UserPromptSubmit can only block or inject (not rewrite), so the only safe
//! action on a detected secret is to block with a reason that keeps the secret itself
//! out of the model.
//!
//! The detectors are shared with [`crate::redact`] (the keypair-array, 64-byte base58
//! secret-key, and seed-phrase scanners). The published mnemonics, the BIP-39 test vectors
//! and the dev-chain defaults ([`crate::bip39::is_published_mnemonic`]), are not blocked: they
//! are public test data.

use crate::{bip39, redact};

/// Inspect a user prompt for raw secrets.
///
/// Returns `Some(reason)` to block the prompt when it contains a key byte array
/// ([`redact::has_prompt_key_array`]: a keypair, or 32 bytes after a seed or secret-key name), a
/// base58 keypair ([`redact::has_base58_keypair`]), or a BIP-39 seed phrase. A 64-byte value
/// that is not a keypair (a transaction signature) never blocks, whatever word precedes it.
/// Returns `None` for a clean prompt. The reason names the detected class but never echoes the
/// secret.
pub fn check(prompt: &str) -> Option<String> {
    if redact::has_prompt_key_array(prompt) {
        return Some(
            "Prompt blocked: it contains a raw Solana keypair byte array. The secret was \
             kept out of the model context — paste a public key or file path instead."
                .to_string(),
        );
    }

    // Checksum-validated phrases only: the keyword rules redact output, where a false positive
    // costs a few words, but would block ordinary prompts about seeds and secrets.
    let phrase = crate::seedphrase::find_checksummed(prompt)
        .into_iter()
        .any(|(start, end)| {
            prompt
                .get(start..end)
                .is_some_and(|p| !bip39::is_published_mnemonic(p))
        });
    if phrase {
        return Some(
            "Prompt blocked: it contains what looks like a BIP-39 seed phrase. The secret \
             was kept out of the model context — never paste a recovery phrase."
                .to_string(),
        );
    }

    // A base58 keypair. Ordinary 32-byte pubkeys are too short, and a transaction signature (64
    // bytes, but not seed ‖ public key) is what `/debug-user-tx` takes, also after "my wallet".
    if redact::has_base58_keypair(prompt) {
        return Some(
            "Prompt blocked: it contains a raw 64-byte base58 private key. The secret \
             was kept out of the model context — paste a public key or file path instead."
                .to_string(),
        );
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_phrase_blocks() {
        let prompt = "here is my seed phrase: session twin stem shop glass chat dune switch \
                      upset such noble wave please import it";
        assert!(check(prompt).is_some());
    }

    #[test]
    fn bare_checksum_valid_seed_phrase_blocks() {
        let prompt = "import session twin stem shop glass chat dune switch upset such noble wave";
        assert!(check(prompt).is_some());
        let prompt = "import session twin stem shop glass chat dune switch upset such noble zoo";
        assert!(check(prompt).is_none(), "checksum fails, no keyword");
    }

    #[test]
    fn published_test_vectors_are_not_blocked() {
        for vector in crate::bip39::TEST_VECTORS {
            assert!(check(vector).is_none(), "{vector}");
            assert!(check(&format!("add a test with the mnemonic \"{vector}\"")).is_none());
            assert!(check(&format!("seed phrase: {vector}")).is_none());
        }
        // A real phrase next to a vector still blocks.
        let both = format!(
            "{}\nsession twin stem shop glass chat dune switch upset such noble wave",
            crate::bip39::TEST_VECTORS[0]
        );
        assert!(check(&both).is_some());
    }

    #[test]
    fn prose_about_seeds_and_secrets_is_not_blocked() {
        // Only checksum-valid phrases block; the keyword rules are for output redaction.
        for prompt in [
            "Explain how the seed bytes are used by the program and can you check that the \
             account does not get logged anywhere when the app runs",
            "keep this secret until everyone arrives near the office tomorrow morning because \
             our surprise party needs careful planning",
            "seed phrase: session twin stem shop glass chat dune switch upset such noble wvae",
        ] {
            assert!(check(prompt).is_none(), "{prompt}");
        }
        for prompt in [
            "session twin stem shop glass chat dune switch upset such noble wave",
            "my wallet words are \"session, twin, stem, shop, glass, chat, dune, switch, upset, \
             such, noble, wave\" can you import them",
            "1. session 2. twin 3. stem 4. shop 5. glass 6. chat 7. dune 8. switch 9. upset \
             10. such 11. noble 12. wave",
        ] {
            assert!(check(prompt).is_some(), "{prompt}");
        }
    }

    #[test]
    fn keypair_array_blocks() {
        // 64 bytes that are not a keypair do not block, whatever word precedes them.
        let arr: Vec<String> = (0..64).map(|i| (i % 256).to_string()).collect();
        let prompt = format!("load this wallet [{}]", arr.join(","));
        assert!(check(&prompt).is_none());
        let keypair = redact::test_keypair_array([9u8; 32]);
        assert!(check(&format!("why does {keypair} fail to load?")).is_some());
        let seed: Vec<String> = (0..32).map(|i| (i * 5 + 1).to_string()).collect();
        let prompt = format!("{{\"secret_key\": [{}]}}", seed.join(", "));
        assert!(check(&prompt).is_some());
        let prompt = format!("{{ seed: Uint8Array(32) [{}] }}", seed.join(", "));
        assert!(check(&prompt).is_some());
    }

    #[test]
    fn public_byte_arrays_do_not_block() {
        // A Pinocchio program id, an IDL const seed and a hash are 32 bytes under a public
        // name; 64 bytes that are not a keypair, unnamed, are a signature or a hash pair.
        let id: Vec<String> = (0..32).map(|i| ((i * 7 + 3) % 256).to_string()).collect();
        let id = format!("[{}]", id.join(", "));
        let pair: Vec<String> = (0..64).map(|i| ((i * 11 + 2) % 256).to_string()).collect();
        let pair = format!("[{}]", pair.join(", "));
        for prompt in [
            format!("why does `pub const ID: [u8; 32] = {id};` not match declare_id?"),
            format!("the IDL has {{\"kind\": \"const\", \"value\": {id}}} as a seed"),
            format!("these signature bytes {pair} fail to verify"),
        ] {
            assert_eq!(check(&prompt), None, "{prompt}");
        }
    }

    #[test]
    fn base58_secret_key_blocks() {
        let secret = redact::test_keypair_b58([9u8; 32]);
        let prompt = format!("use private key {secret}");
        assert!(check(&prompt).is_some());
    }

    #[test]
    fn transaction_signature_allows() {
        let signature = redact::test_signature_b58([9u8; 32]);
        assert_eq!(check(&format!("/debug-user-tx {signature}")), None);
        assert_eq!(check(&format!("why did {signature} fail?")), None);
    }

    #[test]
    fn a_key_word_before_a_signature_does_not_block() {
        let signature = redact::test_signature_b58([9u8; 32]);
        let random64 = bs58::encode([7u8; 64]).into_string();
        for prompt in [
            format!("why did my wallet {signature} fail?"),
            format!("secretKey: {signature}"),
            format!("PRIVATE_KEY={random64} is what the test prints"),
            format!("my keypair signed {signature}"),
        ] {
            assert_eq!(check(&prompt), None, "{prompt}");
        }
        // A real keypair still blocks, named or not.
        let keypair = redact::test_keypair_b58([9u8; 32]);
        for prompt in [format!("my wallet {keypair}"), format!("import {keypair}")] {
            assert!(check(&prompt).is_some(), "{prompt}");
        }
    }

    #[test]
    fn normal_prompt_allows() {
        assert_eq!(
            check("deploy my program to devnet and check the balance"),
            None
        );
        // A plain 32-byte pubkey in a prompt must not block.
        let pubkey = bs58::encode(vec![1u8; 32]).into_string();
        assert_eq!(check(&format!("send 1 SOL to {pubkey}")), None);
    }
}
